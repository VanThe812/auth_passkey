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

/**
 * Authentication plugin for passkeys.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

require_once($CFG->libdir . '/authlib.php');

/**
 * Passkey authentication plugin.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class auth_plugin_passkey extends auth_plugin_base {
    /**
     * Constructor.
     */
    public function __construct() {
        $this->authtype = 'passkey';
        $this->config = get_config('auth_passkey');
    }

    /**
     * Passkeys do not participate in password authentication.
     *
     * @param string $username
     * @param string $password
     * @return bool
     */
    public function user_login($username, $password) {
        return false;
    }

    /**
     * This auth plugin is not an internal password store.
     *
     * @return bool
     */
    public function is_internal() {
        return false;
    }

    /**
     * Always considered configured for v1.
     *
     * @return bool
     */
    public function is_configured() {
        return true;
    }

    /**
     * Do not allow manual assignment as the primary auth method.
     *
     * @return bool
     */
    public function can_be_manually_set() {
        return false;
    }

    /**
     * Hook into the login page for passkey flows.
     *
     * @return void
     */
    public function loginpage_hook() {
        global $PAGE, $SESSION, $errormsg, $errorcode, $frm, $user;

        $manager = new \auth_passkey\webauthn_manager();
        $action = optional_param('auth_passkey_action', '', PARAM_ALPHAEXT);

        if ($action === 'finish_login') {
            $requestid = required_param('auth_passkey_requestid', PARAM_ALPHANUMEXT);
            $response = required_param('auth_passkey_response', PARAM_RAW);
            $result = $manager->verify_login($requestid, $response);

            if (!empty($result['success'])) {
                login_attempt_valid($result['user']);
                $user = $result['user'];
                $frm = (object) [
                    'username' => $result['user']->username,
                    'password' => '',
                ];
            } else {
                if (!empty($result['user']) && !empty($result['countfailure'])) {
                    login_attempt_failed($result['user']);
                }

                if (($result['reason'] ?? AUTH_LOGIN_FAILED) === AUTH_LOGIN_LOCKOUT) {
                    $SESSION->loginerrormsg = get_string('accountlocked', 'admin');
                }

                \core\event\user_login_failed::create([
                    'userid' => ($result['user']->id ?? 0),
                    'other' => [
                        'username' => $result['user']->username ?? 'unknown',
                        'reason' => $result['reason'] ?? AUTH_LOGIN_FAILED,
                    ],
                ])->trigger();

                $errorcode = $result['reason'] ?? AUTH_LOGIN_FAILED;
                $errormsg = get_string('error:loginfailed', 'auth_passkey');
                $SESSION->paramsubmit = (object) [
                    'username' => '',
                    'password' => '',
                ];
            }
        }

        $PAGE->requires->js_call_amd('auth_passkey/login', 'init', [json_encode([
            'beginLoginUrl' => (new \moodle_url('/auth/passkey/ajax.php'))->out(false),
            'buttonLabel' => get_string('loginbutton', 'auth_passkey'),
            'errorMessage' => get_string('error:loginfailed', 'auth_passkey'),
        ])]);
    }

    /**
     * Arm the setup prompt only after a password login succeeds.
     *
     * @param object $user
     * @param string $username
     * @param string $password
     * @return void
     */
    public function user_authenticated_hook(&$user, $username, $password) {
        global $SESSION;

        if ($password === '' || !\auth_passkey\helper::should_prompt_user($user)) {
            return;
        }

        $SESSION->auth_passkey_prompt_armed = $user->id;
    }
}
