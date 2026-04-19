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
 * Settings for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

if ($ADMIN->fulltree) {
    $settings->add(new admin_setting_heading(
        'auth_passkey/pluginname',
        get_string('pluginname', 'auth_passkey'),
        get_string('pluginname_desc', 'auth_passkey'),
    ));

    $settings->add(new admin_setting_configselect(
        'auth_passkey/userverification',
        get_string('settings:userverification', 'auth_passkey'),
        get_string('settings:userverification_help', 'auth_passkey'),
        'preferred',
        [
            'required' => get_string('userverification:required', 'auth_passkey'),
            'preferred' => get_string('userverification:preferred', 'auth_passkey'),
            'discouraged' => get_string('userverification:discouraged', 'auth_passkey'),
        ],
    ));

    $settings->add(new admin_setting_configtext(
        'auth_passkey/promptcooldowndays',
        get_string('settings:promptcooldowndays', 'auth_passkey'),
        get_string('settings:promptcooldowndays_help', 'auth_passkey'),
        30,
        PARAM_INT,
    ));

    $settings->add(new admin_setting_configcheckbox(
        'auth_passkey/rememberloginenabled',
        get_string('settings:rememberloginenabled', 'auth_passkey'),
        get_string('settings:rememberloginenabled_help', 'auth_passkey'),
        1,
    ));

    $settings->add(new admin_setting_configtext(
        'auth_passkey/rememberlogindays',
        get_string('settings:rememberlogindays', 'auth_passkey'),
        get_string('settings:rememberlogindays_help', 'auth_passkey'),
        30,
        PARAM_INT,
    ));
}
