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
 * Tests for helper methods.
 *
 * @package    auth_passkey
 * @category   test
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
final class helper_test extends \advanced_testcase {
    /**
     * Verify the opaque handle is deterministic per user.
     *
     * @return void
     */
    public function test_get_user_handle_is_deterministic(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user(['auth' => 'manual']);

        $this->assertSame(helper::get_user_handle($user), helper::get_user_handle($user->id));
        $this->assertSame(
            helper::get_user_handle_hash(helper::get_user_handle($user)),
            helper::get_user_handle_hash(helper::get_user_handle($user->id)),
        );
    }

    /**
     * Only manual users are in scope for v1.
     *
     * @return void
     */
    public function test_is_supported_user(): void {
        $this->resetAfterTest();
        $manualuser = $this->getDataGenerator()->create_user(['auth' => 'manual']);
        $externaluser = $this->getDataGenerator()->create_user(['auth' => 'oauth2']);

        $this->assertTrue(helper::is_supported_user($manualuser));
        $this->assertFalse(helper::is_supported_user($externaluser));
    }

    /**
     * Dismissing the prompt should set the user preference.
     *
     * @return void
     */
    public function test_dismiss_prompt_sets_preference(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user(['auth' => 'manual']);

        helper::dismiss_prompt($user->id);
        $this->assertGreaterThan(time(), (int) get_user_preferences(helper::PROMPTPREF, 0, $user->id));
    }
}
