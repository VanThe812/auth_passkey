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

use html_writer;
use moodle_url;
use stdClass;

/**
 * Shared helper methods for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class helper {
    /** @var string */
    public const PROMPTPREF = 'auth_passkey_prompt_dismisseduntil';

    /**
     * Check whether the user is in scope for v1 passkey support.
     *
     * @param stdClass|null $user
     * @return bool
     */
    public static function is_supported_user(?stdClass $user): bool {
        if (empty($user) || empty($user->id)) {
            return false;
        }

        if (isguestuser($user) || !empty($user->deleted) || !empty($user->suspended)) {
            return false;
        }

        return ($user->auth ?? '') === 'manual' && is_enabled_auth('manual');
    }

    /**
     * Get the configured user verification policy.
     *
     * @return string
     */
    public static function get_user_verification(): string {
        $value = (string) get_config('auth_passkey', 'userverification');
        if (!in_array($value, ['required', 'preferred', 'discouraged'], true)) {
            $value = 'preferred';
        }
        return $value;
    }

    /**
     * Get the relying party ID from wwwroot.
     *
     * @return string
     */
    public static function get_rpid(): string {
        global $CFG;
        return (new moodle_url($CFG->wwwroot))->get_host();
    }

    /**
     * Build a deterministic opaque user handle for a user id.
     *
     * @param int|stdClass $user
     * @return string
     */
    public static function get_user_handle(int|stdClass $user): string {
        $userid = is_object($user) ? (int) $user->id : (int) $user;
        return hash_hmac('sha256', (string) $userid, get_site_identifier(), true);
    }

    /**
     * Hash binary user handle.
     *
     * @param string $handle
     * @return string
     */
    public static function get_user_handle_hash(string $handle): string {
        return hash('sha256', $handle);
    }

    /**
     * Hash binary credential ID.
     *
     * @param string $credentialid
     * @return string
     */
    public static function get_credential_hash(string $credentialid): string {
        return hash('sha256', $credentialid);
    }

    /**
     * Get prompt cooldown in days.
     *
     * @return int
     */
    public static function get_prompt_cooldown_days(): int {
        $days = (int) get_config('auth_passkey', 'promptcooldowndays');
        return $days > 0 ? $days : 30;
    }

    /**
     * Whether a user should be prompted to add a passkey.
     *
     * @param stdClass $user
     * @return bool
     */
    public static function should_prompt_user(stdClass $user): bool {
        if (!self::is_supported_user($user)) {
            return false;
        }

        if (get_user_preferences(self::PROMPTPREF, 0, $user) > time()) {
            return false;
        }

        $context = \context_user::instance($user->id);
        if (!has_capability('auth/passkey:manageownpasskeys', $context, $user)) {
            return false;
        }

        $repo = new credential_repository();
        return !$repo->user_has_active_credentials($user->id);
    }

    /**
     * Dismiss the setup prompt for a user.
     *
     * @param int $userid
     * @return void
     */
    public static function dismiss_prompt(int $userid): void {
        $until = time() + (self::get_prompt_cooldown_days() * DAYSECS);
        set_user_preference(self::PROMPTPREF, $until, $userid);
    }

    /**
     * Clear prompt dismissal state for a user.
     *
     * @param int $userid
     * @return void
     */
    public static function clear_prompt_dismissal(int $userid): void {
        set_user_preference(self::PROMPTPREF, 0, $userid);
    }

    /**
     * Check whether the current page is the login page.
     *
     * @return bool
     */
    public static function is_login_page(): bool {
        global $PAGE;
        return $PAGE->url->compare(new moodle_url('/login/index.php'), URL_MATCH_BASE);
    }

    /**
     * Render the setup prompt markup.
     *
     * @return string
     */
    public static function render_prompt_markup(): string {
        $title = get_string('notice:prompttitle', 'auth_passkey');
        $body = get_string('notice:promptbody', 'auth_passkey');
        $create = get_string('notice:promptcreate', 'auth_passkey');
        $dismiss = get_string('notice:promptdismiss', 'auth_passkey');

        $content = html_writer::tag('h3', s($title), ['style' => 'margin:0 0 8px 0;font-size:18px;']) .
            html_writer::tag('p', s($body), ['style' => 'margin:0 0 12px 0;']) .
            html_writer::div(
                html_writer::tag('button', s($create), [
                    'type' => 'button',
                    'id' => 'auth-passkey-prompt-create',
                    'class' => 'btn btn-primary mr-2',
                ]) .
                html_writer::tag('button', s($dismiss), [
                    'type' => 'button',
                    'id' => 'auth-passkey-prompt-dismiss',
                    'class' => 'btn btn-secondary',
                ]),
                '',
                ['style' => 'display:flex;gap:8px;flex-wrap:wrap;'],
            );

        return html_writer::div(
            $content,
            'auth-passkey-prompt',
            [
                'id' => 'auth-passkey-prompt',
                'style' => 'position:fixed;right:24px;bottom:24px;z-index:1050;max-width:380px;padding:16px;border-radius:12px;background:#fff;box-shadow:0 10px 30px rgba(0,0,0,.15);border:1px solid #dbe2ea;',
            ],
        );
    }
}
