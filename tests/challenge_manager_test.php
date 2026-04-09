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
 * Tests for session challenge management.
 *
 * @package    auth_passkey
 * @category   test
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
final class challenge_manager_test extends \advanced_testcase {
    /**
     * Challenges can only be consumed once.
     *
     * @return void
     */
    public function test_store_and_consume_once(): void {
        $this->resetAfterTest();
        $manager = new challenge_manager();

        $requestid = $manager->store('login', 'abc123', ['userid' => 123], 300);
        $record = $manager->consume($requestid, 'login');

        $this->assertSame('abc123', $record['challenge']);
        $this->assertNull($manager->consume($requestid, 'login'));
    }

    /**
     * Expired challenges are removed during cleanup.
     *
     * @return void
     */
    public function test_cleanup_removes_expired_challenges(): void {
        global $SESSION;

        $this->resetAfterTest();
        $manager = new challenge_manager();
        $SESSION->auth_passkey_challenges = [
            'expired' => [
                'type' => 'login',
                'challenge' => 'deadbeef',
                'data' => [],
                'expires' => time() - 1,
            ],
        ];

        $manager->cleanup();
        $this->assertSame([], $SESSION->auth_passkey_challenges);
    }
}
