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
 * Tests for passkey credential storage.
 *
 * @package    auth_passkey
 * @category   test
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
final class credential_repository_test extends \advanced_testcase {
    /**
     * Credentials can be created, looked up, and revoked.
     *
     * @return void
     */
    public function test_create_and_revoke_credential(): void {
        $this->resetAfterTest();
        $user = $this->getDataGenerator()->create_user(['auth' => 'manual']);
        $repository = new credential_repository();

        $registration = (object) [
            'credentialId' => base64_encode('credential-123'),
            'credentialPublicKey' => '-----BEGIN PUBLIC KEY-----fake-----END PUBLIC KEY-----',
            'AAGUID' => base64_encode('aaguid'),
            'signatureCounter' => 5,
        ];

        $credential = $repository->create_credential($user, 'Laptop', $registration, ['internal']);

        $this->assertTrue($repository->user_has_active_credentials($user->id));
        $this->assertNotNull($repository->get_credential_by_base64_id($registration->credentialId));

        $repository->revoke_credential($credential->id, $user->id);
        $this->assertFalse($repository->user_has_active_credentials($user->id));
    }
}
