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

/**
 * Hook callbacks for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class hook_callbacks {
    /**
     * Arm the post-login prompt on the next HTML page.
     *
     * @param \core_user\hook\after_login_completed $hook
     * @return void
     */
    public static function after_login_completed(\core_user\hook\after_login_completed $hook): void {
        global $SESSION, $USER;

        $remembermanager = new remember_login_manager();
        $remembermanager->refresh_cookie_for_user($USER);

        if (empty($SESSION->auth_passkey_prompt_armed) || (int) $SESSION->auth_passkey_prompt_armed !== (int) $USER->id) {
            return;
        }

        unset($SESSION->auth_passkey_prompt_armed);
        if (helper::should_prompt_user($USER)) {
            $SESSION->auth_passkey_prompt_pending = 1;
        }
    }

    /**
     * Add the setup prompt near the start of the page body.
     *
     * This is the preferred render point because many themes always include
     * standard_top_of_body_html, while some flows may never surface the footer
     * of the transient login request where the prompt was armed.
     *
     * @param \core\hook\output\before_standard_top_of_body_html_generation $hook
     * @return void
     */
    public static function before_standard_top_of_body_html_generation(
        \core\hook\output\before_standard_top_of_body_html_generation $hook,
    ): void {
        self::render_pending_prompt($hook);
    }

    /**
     * Add the setup prompt when it has been armed by a password login.
     *
     * @param \core\hook\output\before_standard_footer_html_generation $hook
     * @return void
     */
    public static function before_standard_footer_html_generation(
        \core\hook\output\before_standard_footer_html_generation $hook,
    ): void {
        self::render_pending_prompt($hook);
    }

    /**
     * Render the prompt on the next eligible HTML page for the current user.
     *
     * @param \core\hook\output\before_standard_top_of_body_html_generation|
     *     \core\hook\output\before_standard_footer_html_generation $hook
     * @return void
     */
    private static function render_pending_prompt(
        \core\hook\output\before_standard_top_of_body_html_generation |
        \core\hook\output\before_standard_footer_html_generation $hook,
    ): void {
        global $PAGE, $SESSION, $USER;

        if (empty($SESSION->auth_passkey_prompt_pending) || !isloggedin() || isguestuser()) {
            return;
        }

        unset($SESSION->auth_passkey_prompt_pending);
        if (!helper::should_prompt_user($USER)) {
            return;
        }

        $hook->add_html(helper::render_prompt_markup());
        $PAGE->requires->js_call_amd('auth_passkey/register', 'initPrompt', [json_encode([
            'beginRegistrationUrl' => (new \moodle_url('/auth/passkey/ajax.php'))->out(false),
            'manageUrl' => (new \moodle_url('/auth/passkey/manage.php'))->out(false),
            'sesskey' => sesskey(),
            'strings' => [
                'namePrompt' => get_string('prompt:name', 'auth_passkey'),
                'nameDefault' => get_string('prompt:namedefault', 'auth_passkey'),
                'browserNotSupported' => get_string('error:browsernotsupported', 'auth_passkey'),
            ],
        ])]);
    }
}
