<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace auth_passkey;

defined('MOODLE_INTERNAL') || die();

require_once($CFG->libdir . '/webauthn/src/WebAuthn.php');

use lbuchs\WebAuthn\Binary\ByteBuffer;
use lbuchs\WebAuthn\WebAuthn;
use lbuchs\WebAuthn\WebAuthnException;
use stdClass;

/**
 * WebAuthn orchestration for passkey registration and login.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class webauthn_manager {
    /** @var int */
    private const TIMEOUT = 20;
    /** @var int */
    private const CHALLENGETTL = 300;

    /** @var credential_repository */
    private $repository;
    /** @var challenge_manager */
    private $challenges;

    /**
     * Constructor.
     *
     * @param credential_repository|null $repository
     * @param challenge_manager|null $challenges
     */
    public function __construct(
        ?credential_repository $repository = null,
        ?challenge_manager $challenges = null,
    ) {
        $this->repository = $repository ?? new credential_repository();
        $this->challenges = $challenges ?? new challenge_manager();
    }

    /**
     * Start a usernameless login challenge.
     *
     * @return array
     */
    public function begin_login(): array {
        $webauthn = $this->get_webauthn();
        $options = $webauthn->getGetArgs([], self::TIMEOUT, true, true, true, true, true, helper::get_user_verification());
        $requestid = $this->challenges->store('login', $webauthn->getChallenge()->getHex(), [], self::CHALLENGETTL);
        return [
            'requestid' => $requestid,
            'options' => $options,
        ];
    }

    /**
     * Verify a login assertion.
     *
     * @param string $requestid
     * @param string $responsejson
     * @return array
     */
    public function verify_login(string $requestid, string $responsejson): array {
        $challenge = $this->challenges->consume($requestid, 'login');
        if (!$challenge) {
            return $this->failure(AUTH_LOGIN_FAILED, null, false);
        }

        try {
            $post = json_decode($responsejson, false, 512, JSON_THROW_ON_ERROR);
            $credential = $this->repository->get_credential_by_base64_id((string) ($post->id ?? ''));
            if (!$credential || !empty($credential->revoked)) {
                return $this->failure(AUTH_LOGIN_FAILED, null, false);
            }

            $user = get_complete_user_data('id', $credential->userid);
            if (!helper::is_supported_user($user)) {
                return $this->failure(AUTH_LOGIN_SUSPENDED, $user, false);
            }

            if (login_is_lockedout($user)) {
                return $this->failure(AUTH_LOGIN_LOCKOUT, $user, false);
            }

            $rawuserhandle = null;
            if (!empty($post->userHandle)) {
                $rawuserhandle = base64_decode($post->userHandle, true);
                if ($rawuserhandle === false ||
                    helper::get_user_handle_hash($rawuserhandle) !== $credential->userhandlehash) {
                    return $this->failure(AUTH_LOGIN_FAILED, $user, true);
                }
            }

            $webauthn = $this->get_webauthn();
            $verified = $webauthn->processGet(
                base64_decode((string) $post->clientDataJSON, true),
                base64_decode((string) $post->authenticatorData, true),
                base64_decode((string) $post->signature, true),
                $credential->credentialpublickey,
                ByteBuffer::fromHex($challenge['challenge']),
                (int) $credential->signcounter,
                helper::get_user_verification() === 'required',
            );

            if (!$verified) {
                return $this->failure(AUTH_LOGIN_FAILED, $user, true);
            }

            $newcounter = $webauthn->getSignatureCounter();
            if ($newcounter !== null) {
                $this->repository->mark_used((int) $credential->id, $newcounter);
            } else {
                $this->repository->mark_used((int) $credential->id, (int) $credential->signcounter);
            }

            return [
                'success' => true,
                'reason' => AUTH_LOGIN_OK,
                'user' => $user,
                'credential' => $credential,
                'countfailure' => false,
            ];
        } catch (\Throwable $e) {
            if (!empty($user) && $user instanceof stdClass) {
                return $this->failure(AUTH_LOGIN_FAILED, $user, true);
            }
            return $this->failure(AUTH_LOGIN_FAILED, null, false);
        }
    }

    /**
     * Start a passkey registration challenge for a user.
     *
     * @param stdClass $user
     * @return array
     */
    public function begin_registration(stdClass $user): array {
        if (!helper::is_supported_user($user)) {
            throw new \moodle_exception('error:unsupporteduser', 'auth_passkey');
        }

        $credentialids = [];
        foreach ($this->repository->get_active_credentials_for_user($user->id) as $credential) {
            $decoded = base64_decode($credential->credentialid, true);
            if ($decoded !== false) {
                $credentialids[] = $decoded;
            }
        }

        $webauthn = $this->get_webauthn();
        $options = $webauthn->getCreateArgs(
            helper::get_user_handle($user),
            $user->username,
            fullname($user),
            self::TIMEOUT,
            'required',
            helper::get_user_verification(),
            null,
            $credentialids,
        );

        $requestid = $this->challenges->store(
            'register',
            $webauthn->getChallenge()->getHex(),
            ['userid' => $user->id],
            self::CHALLENGETTL,
        );

        return [
            'requestid' => $requestid,
            'options' => $options,
        ];
    }

    /**
     * Finish passkey registration.
     *
     * @param stdClass $user
     * @param string $requestid
     * @param string $label
     * @param string $responsejson
     * @return stdClass
     */
    public function finish_registration(stdClass $user, string $requestid, string $label, string $responsejson): stdClass {
        if (!helper::is_supported_user($user)) {
            throw new \moodle_exception('error:unsupporteduser', 'auth_passkey');
        }

        $label = trim($label);
        if ($label === '') {
            throw new \moodle_exception('error:missinglabel', 'auth_passkey');
        }

        $challenge = $this->challenges->consume($requestid, 'register');
        if (!$challenge || (int) ($challenge['data']['userid'] ?? 0) !== (int) $user->id) {
            throw new \moodle_exception('error:invalidrequest', 'auth_passkey');
        }

        $post = json_decode($responsejson, false, 512, JSON_THROW_ON_ERROR);
        if (empty($post->clientDataJSON) || empty($post->attestationObject)) {
            throw new \moodle_exception('error:missingresponse', 'auth_passkey');
        }

        $webauthn = $this->get_webauthn();
        $registration = $webauthn->processCreate(
            base64_decode((string) $post->clientDataJSON, true),
            base64_decode((string) $post->attestationObject, true),
            ByteBuffer::fromHex($challenge['challenge']),
            helper::get_user_verification() === 'required',
            true,
            false,
        );

        $registration->credentialId = base64_encode($registration->credentialId);
        $registration->AAGUID = base64_encode($registration->AAGUID);
        unset($registration->certificate, $registration->certificateChain, $registration->certificateIssuer, $registration->certificateSubject);

        $transports = null;
        if (!empty($post->transports) && is_array($post->transports)) {
            $transports = [];
            foreach ($post->transports as $transport) {
                $transport = clean_param($transport, PARAM_ALPHANUMEXT);
                if ($transport !== '') {
                    $transports[] = $transport;
                }
            }
        }

        helper::clear_prompt_dismissal($user->id);
        return $this->repository->create_credential($user, $label, $registration, $transports);
    }

    /**
     * Construct a login failure payload.
     *
     * @param int $reason
     * @param stdClass|null $user
     * @param bool $countfailure
     * @return array
     */
    private function failure(int $reason, ?stdClass $user, bool $countfailure): array {
        return [
            'success' => false,
            'reason' => $reason,
            'user' => $user,
            'credential' => null,
            'countfailure' => $countfailure,
        ];
    }

    /**
     * Create the WebAuthn server instance.
     *
     * @return WebAuthn
     */
    private function get_webauthn(): WebAuthn {
        global $SITE;
        return new WebAuthn($SITE->fullname, helper::get_rpid());
    }
}
