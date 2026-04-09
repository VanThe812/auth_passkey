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

use dml_exception;
use moodle_database;
use stdClass;

/**
 * Repository for stored passkey credentials.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class credential_repository {
    /** @var moodle_database */
    private $db;

    /**
     * Constructor.
     *
     * @param moodle_database|null $db
     */
    public function __construct(?moodle_database $db = null) {
        global $DB;
        $this->db = $db ?? $DB;
    }

    /**
     * Check whether a user has active passkeys.
     *
     * @param int $userid
     * @return bool
     */
    public function user_has_active_credentials(int $userid): bool {
        return $this->db->record_exists('auth_passkey_credentials', ['userid' => $userid, 'revoked' => 0]);
    }

    /**
     * Fetch active passkeys for a user.
     *
     * @param int $userid
     * @return array
     */
    public function get_active_credentials_for_user(int $userid): array {
        return $this->db->get_records(
            'auth_passkey_credentials',
            ['userid' => $userid, 'revoked' => 0],
            'timecreated ASC',
        );
    }

    /**
     * Fetch a passkey by base64-encoded credential id.
     *
     * @param string $credentialid
     * @return stdClass|null
     */
    public function get_credential_by_base64_id(string $credentialid): ?stdClass {
        $rawcredentialid = base64_decode($credentialid, true);
        if ($rawcredentialid === false) {
            return null;
        }

        $hash = helper::get_credential_hash($rawcredentialid);
        return $this->db->get_record('auth_passkey_credentials', ['credentialidhash' => $hash], '*', IGNORE_MISSING) ?: null;
    }

    /**
     * Create a credential record.
     *
     * @param stdClass $user
     * @param string $label
     * @param stdClass $registration
     * @param array|null $transports
     * @return stdClass
     * @throws dml_exception
     */
    public function create_credential(stdClass $user, string $label, stdClass $registration, ?array $transports = null): stdClass {
        $rawcredentialid = base64_decode($registration->credentialId, true);
        if ($rawcredentialid === false) {
            throw new \moodle_exception('error:registrationfailed', 'auth_passkey');
        }

        $hash = helper::get_credential_hash($rawcredentialid);
        if ($this->db->record_exists('auth_passkey_credentials', ['credentialidhash' => $hash])) {
            throw new \moodle_exception('error:credentialexists', 'auth_passkey');
        }

        $now = time();
        $record = (object) [
            'userid' => $user->id,
            'credentialid' => $registration->credentialId,
            'credentialidhash' => $hash,
            'credentialpublickey' => $registration->credentialPublicKey,
            'userhandlehash' => helper::get_user_handle_hash(helper::get_user_handle($user)),
            'label' => trim($label),
            'aaguid' => $registration->AAGUID ?? null,
            'transports' => $transports ? json_encode(array_values($transports)) : null,
            'signcounter' => (int) ($registration->signatureCounter ?? 0),
            'lastused' => null,
            'timecreated' => $now,
            'timemodified' => $now,
            'createdfromip' => getremoteaddr(),
            'revoked' => 0,
        ];

        $record->id = $this->db->insert_record('auth_passkey_credentials', $record);
        return $record;
    }

    /**
     * Update credential usage after successful verification.
     *
     * @param int $credentialid
     * @param int $signcounter
     * @return void
     */
    public function mark_used(int $credentialid, int $signcounter): void {
        $record = (object) [
            'id' => $credentialid,
            'signcounter' => $signcounter,
            'lastused' => time(),
            'timemodified' => time(),
        ];
        $this->db->update_record('auth_passkey_credentials', $record);
    }

    /**
     * Revoke a credential belonging to a user.
     *
     * @param int $credentialid
     * @param int $userid
     * @return bool
     */
    public function revoke_credential(int $credentialid, int $userid): bool {
        $record = $this->db->get_record('auth_passkey_credentials', ['id' => $credentialid, 'userid' => $userid], '*', IGNORE_MISSING);
        if (!$record) {
            return false;
        }

        $record->revoked = 1;
        $record->timemodified = time();
        $this->db->update_record('auth_passkey_credentials', $record);
        return true;
    }
}
