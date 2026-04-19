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

namespace auth_passkey\privacy;

defined('MOODLE_INTERNAL') || die();

use core_privacy\local\metadata\collection;
use core_privacy\local\request\transform;
use core_privacy\local\request\writer;

/**
 * Privacy provider for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class provider implements
    \core_privacy\local\metadata\provider,
    \core_privacy\local\request\user_preference_provider {

    /**
     * Returns metadata.
     *
     * @param collection $collection
     * @return collection
     */
    public static function get_metadata(collection $collection): collection {
        $collection->add_database_table('auth_passkey_credentials', [
            'userid' => 'privacy:metadata:auth_passkey_credentials:userid',
            'credentialid' => 'privacy:metadata:auth_passkey_credentials:credentialid',
            'credentialidhash' => 'privacy:metadata:auth_passkey_credentials:credentialidhash',
            'credentialpublickey' => 'privacy:metadata:auth_passkey_credentials:credentialpublickey',
            'userhandlehash' => 'privacy:metadata:auth_passkey_credentials:userhandlehash',
            'label' => 'privacy:metadata:auth_passkey_credentials:label',
            'aaguid' => 'privacy:metadata:auth_passkey_credentials:aaguid',
            'transports' => 'privacy:metadata:auth_passkey_credentials:transports',
            'signcounter' => 'privacy:metadata:auth_passkey_credentials:signcounter',
            'lastused' => 'privacy:metadata:auth_passkey_credentials:lastused',
            'timecreated' => 'privacy:metadata:auth_passkey_credentials:timecreated',
            'timemodified' => 'privacy:metadata:auth_passkey_credentials:timemodified',
            'createdfromip' => 'privacy:metadata:auth_passkey_credentials:createdfromip',
            'revoked' => 'privacy:metadata:auth_passkey_credentials:revoked',
        ], 'privacy:metadata:auth_passkey_credentials');

        $collection->add_database_table('auth_passkey_remember_tokens', [
            'userid' => 'privacy:metadata:auth_passkey_remember_tokens:userid',
            'selector' => 'privacy:metadata:auth_passkey_remember_tokens:selector',
            'tokenhash' => 'privacy:metadata:auth_passkey_remember_tokens:tokenhash',
            'expiresat' => 'privacy:metadata:auth_passkey_remember_tokens:expiresat',
            'timecreated' => 'privacy:metadata:auth_passkey_remember_tokens:timecreated',
            'timemodified' => 'privacy:metadata:auth_passkey_remember_tokens:timemodified',
            'createdfromip' => 'privacy:metadata:auth_passkey_remember_tokens:createdfromip',
            'useragent' => 'privacy:metadata:auth_passkey_remember_tokens:useragent',
        ], 'privacy:metadata:auth_passkey_remember_tokens');

        $collection->add_user_preference(\auth_passkey\helper::PROMPTPREF,
            'privacy:metadata:preference:promptdismisseduntil');

        return $collection;
    }

    /**
     * Export all user preferences for the plugin.
     *
     * @param int $userid
     * @return void
     */
    public static function export_user_preferences(int $userid): void {
        $dismisseduntil = get_user_preferences(\auth_passkey\helper::PROMPTPREF, null, $userid);
        if ($dismisseduntil === null) {
            return;
        }

        writer::export_user_preference(
            'auth_passkey',
            \auth_passkey\helper::PROMPTPREF,
            transform::datetime((int) $dismisseduntil),
            get_string('privacy:metadata:preference:promptdismisseduntil', 'auth_passkey'),
        );
    }
}
