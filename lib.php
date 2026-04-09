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
 * Library callbacks for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

/**
 * Add passkey management into the user preferences page.
 *
 * @param navigation_node $useraccount
 * @param stdClass $user
 * @param context_user $context
 * @param stdClass $course
 * @param context_course $coursecontext
 * @return void
 */
function auth_passkey_extend_navigation_user_settings(
    navigation_node $useraccount,
    stdClass $user,
    context_user $context,
    stdClass $course,
    context_course $coursecontext,
): void {
    global $PAGE, $USER;

    if (\core\session\manager::is_loggedinas() || $user->id !== $USER->id) {
        return;
    }

    if (!$PAGE->url->compare(new moodle_url('/user/preferences.php'), URL_MATCH_BASE)) {
        return;
    }

    if (!\auth_passkey\helper::is_supported_user($USER)) {
        return;
    }

    if (!has_capability('auth/passkey:manageownpasskeys', $context)) {
        return;
    }

    $parent = $useraccount->parent->find('useraccount', navigation_node::TYPE_CONTAINER);
    if ($parent) {
        $parent->add(get_string('manage', 'auth_passkey'), new moodle_url('/auth/passkey/manage.php'));
    }
}
