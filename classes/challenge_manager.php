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
 * One-time session-backed challenge store.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class challenge_manager {
    /** @var string */
    private const SESSIONKEY = 'auth_passkey_challenges';

    /**
     * Store a challenge and return its request id.
     *
     * @param string $type
     * @param string $challengehex
     * @param array $data
     * @param int $ttl
     * @return string
     */
    public function store(string $type, string $challengehex, array $data = [], int $ttl = 300): string {
        global $SESSION;

        $this->cleanup();
        $requestid = bin2hex(random_bytes(16));
        $SESSION->{self::SESSIONKEY}[$requestid] = [
            'type' => $type,
            'challenge' => $challengehex,
            'data' => $data,
            'expires' => time() + $ttl,
        ];
        return $requestid;
    }

    /**
     * Consume a stored challenge.
     *
     * @param string $requestid
     * @param string $type
     * @return array|null
     */
    public function consume(string $requestid, string $type): ?array {
        global $SESSION;

        $this->cleanup();
        $record = $SESSION->{self::SESSIONKEY}[$requestid] ?? null;
        if (!$record || ($record['type'] ?? '') !== $type) {
            return null;
        }

        unset($SESSION->{self::SESSIONKEY}[$requestid]);
        return $record;
    }

    /**
     * Remove expired challenges from the session store.
     *
     * @return void
     */
    public function cleanup(): void {
        global $SESSION;

        if (!isset($SESSION->{self::SESSIONKEY}) || !is_array($SESSION->{self::SESSIONKEY})) {
            $SESSION->{self::SESSIONKEY} = [];
            return;
        }

        $now = time();
        foreach ($SESSION->{self::SESSIONKEY} as $requestid => $record) {
            if (($record['expires'] ?? 0) <= $now) {
                unset($SESSION->{self::SESSIONKEY}[$requestid]);
            }
        }
    }
}
