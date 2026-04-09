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
 * AJAX endpoint for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define('AJAX_SCRIPT', true);
define('NO_DEBUG_DISPLAY', true);

require_once(__DIR__ . '/../../config.php');

$action = required_param('action', PARAM_ALPHAEXT);
$manager = new \auth_passkey\webauthn_manager();

/**
 * Send a JSON response and stop execution.
 *
 * @param array $payload
 * @param int $status
 * @return never
 */
function auth_passkey_send_json(array $payload, int $status = 200): never {
    @header('Content-Type: application/json; charset=utf-8');
    http_response_code($status);
    echo json_encode($payload);
    die;
}

/**
 * Ensure the current user can manage their own passkeys.
 *
 * @return void
 */
function auth_passkey_require_user_access(): void {
    global $USER;

    if (!isloggedin() || isguestuser()) {
        auth_passkey_send_json([
            'success' => false,
            'message' => get_string('error:permissiondenied', 'auth_passkey'),
        ], 403);
    }

    require_sesskey();
    $context = context_user::instance($USER->id);
    if (!has_capability('auth/passkey:manageownpasskeys', $context)) {
        auth_passkey_send_json([
            'success' => false,
            'message' => get_string('error:permissiondenied', 'auth_passkey'),
        ], 403);
    }
}

try {
    switch ($action) {
        case 'begin_login':
            $logintoken = required_param('logintoken', PARAM_RAW_TRIMMED);
            if (!\core\session\manager::validate_login_token($logintoken)) {
                auth_passkey_send_json([
                    'success' => false,
                    'message' => get_string('error:invalidrequest', 'auth_passkey'),
                ], 403);
            }

            auth_passkey_send_json([
                'success' => true,
            ] + $manager->begin_login());

        case 'begin_registration':
            auth_passkey_require_user_access();
            if (!\auth_passkey\helper::is_supported_user($USER)) {
                auth_passkey_send_json([
                    'success' => false,
                    'message' => get_string('error:unsupporteduser', 'auth_passkey'),
                ], 400);
            }

            auth_passkey_send_json([
                'success' => true,
            ] + $manager->begin_registration($USER));

        case 'finish_registration':
            auth_passkey_require_user_access();
            $requestid = required_param('requestid', PARAM_ALPHANUMEXT);
            $label = required_param('label', PARAM_TEXT);
            $response = required_param('response', PARAM_RAW);
            $credential = $manager->finish_registration($USER, $requestid, $label, $response);
            auth_passkey_send_json([
                'success' => true,
                'id' => $credential->id,
                'message' => get_string('notice:created', 'auth_passkey'),
            ]);

        case 'dismiss_prompt':
            auth_passkey_require_user_access();
            \auth_passkey\helper::dismiss_prompt($USER->id);
            auth_passkey_send_json([
                'success' => true,
            ]);

        default:
            auth_passkey_send_json([
                'success' => false,
                'message' => get_string('error:invalidrequest', 'auth_passkey'),
            ], 404);
    }
} catch (\Throwable $e) {
    auth_passkey_send_json([
        'success' => false,
        'message' => $e instanceof moodle_exception ? $e->getMessage() : get_string('error:invalidrequest', 'auth_passkey'),
    ], 400);
}
