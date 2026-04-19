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
     * Attempt auto-login from a persistent remember cookie before redirecting
     * to the login page.
     *
     * @return void
     */
    public function pre_loginpage_hook() {
        if (isloggedin()) {
            return;
        }

        $manager = new \auth_passkey\remember_login_manager();
        $manager->login_user_from_cookie();
    }

    /**
     * Hook into the login page for passkey flows.
     *
     * @return void
     */
    public function loginpage_hook() {
        global $PAGE, $SESSION, $errormsg, $errorcode, $frm, $user;

        if (!isloggedin() && $this->should_attempt_remembered_login()) {
            $remembermanager = new \auth_passkey\remember_login_manager();
            if ($remembermanager->login_user_from_cookie()) {
                redirect(core_login_get_return_url());
            }
        }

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
                if ($this->has_submitted_password_credentials()) {
                    return;
                }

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

    /**
     * Remove the remember token for the current browser when the user logs out.
     *
     * @return void
     */
    public function prelogout_hook() {
        $manager = new \auth_passkey\remember_login_manager();
        $manager->delete_current_cookie_token();
    }

    /**
     * Whether the login page should attempt remembered login automatically.
     *
     * @return bool
     */
    private function should_attempt_remembered_login(): bool {
        if (!\auth_passkey\remember_login_manager::is_enabled()) {
            return false;
        }

        if (data_submitted()) {
            return false;
        }

        return optional_param('auth_passkey_action', '', PARAM_ALPHAEXT) === '';
    }

    /**
     * Whether the current request also contains a normal username/password
     * submission that should be allowed to continue if passkey verification
     * fails because of a stale or duplicated passkey submit.
     *
     * @return bool
     */
    private function has_submitted_password_credentials(): bool {
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
            return false;
        }

        $username = trim((string) optional_param('username', '', PARAM_RAW));
        $password = (string) optional_param('password', '', PARAM_RAW);

        return $username !== '' && $password !== '';
    }
}
