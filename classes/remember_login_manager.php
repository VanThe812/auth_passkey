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

use stdClass;

/**
 * Persistent remember-login token handling for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class remember_login_manager {
    /** @var string */
    private const TABLENAME = 'auth_passkey_remember_tokens';

    /** @var string */
    private const COOKIENAME = 'MoodlePasskeyRemember';

    /** @var int */
    private const SELECTORBYTES = 12;

    /** @var int */
    private const TOKENBYTES = 32;

    /** @var \moodle_database */
    private \moodle_database $db;

    /**
     * Constructor.
     *
     * @param \moodle_database|null $db
     */
    public function __construct(?\moodle_database $db = null) {
        global $DB;

        $this->db = $db ?? $DB;
    }

    /**
     * Whether persistent remember-login is enabled.
     *
     * @return bool
     */
    public static function is_enabled(): bool {
        return (int) get_config('auth_passkey', 'rememberloginenabled') === 1;
    }

    /**
     * Get remember-login lifetime in days.
     *
     * @return int
     */
    public static function get_lifetime_days(): int {
        $days = (int) get_config('auth_passkey', 'rememberlogindays');
        return $days > 0 ? $days : 30;
    }

    /**
     * Attempt automatic login from a valid remember cookie.
     *
     * @return bool
     */
    public function login_user_from_cookie(): bool {
        if (!self::is_enabled() || isloggedin()) {
            return false;
        }

        $payload = $this->get_cookie_payload();
        if (!$payload) {
            return false;
        }

        [$selector, $token] = $payload;
        $this->delete_expired_tokens();

        $record = $this->db->get_record(self::TABLENAME, ['selector' => $selector], '*', IGNORE_MISSING);
        if (!$record) {
            $this->clear_cookie();
            return false;
        }

        if ((int) $record->expiresat <= time()) {
            $this->db->delete_records(self::TABLENAME, ['id' => $record->id]);
            $this->clear_cookie();
            return false;
        }

        if (!hash_equals($record->tokenhash, self::hash_token($token))) {
            $this->db->delete_records(self::TABLENAME, ['id' => $record->id]);
            $this->clear_cookie();
            return false;
        }

        $user = \core_user::get_user($record->userid, '*', IGNORE_MISSING);
        if (!$user || !helper::is_supported_user($user)) {
            $this->db->delete_records(self::TABLENAME, ['id' => $record->id]);
            $this->clear_cookie();
            return false;
        }

        complete_user_login($user);
        return true;
    }

    /**
     * Refresh the remember cookie for the current browser.
     *
     * @param stdClass $user
     * @return void
     */
    public function refresh_cookie_for_user(stdClass $user): void {
        if (!self::is_enabled() || !helper::is_supported_user($user) || \core\session\manager::is_loggedinas()) {
            $this->clear_cookie();
            return;
        }

        $this->delete_expired_tokens();
        $this->delete_current_cookie_token();

        $selector = bin2hex(random_bytes(self::SELECTORBYTES));
        $token = self::base64url_encode(random_bytes(self::TOKENBYTES));
        $now = time();
        $expiresat = $now + (self::get_lifetime_days() * DAYSECS);

        $record = (object) [
            'userid' => $user->id,
            'selector' => $selector,
            'tokenhash' => self::hash_token($token),
            'expiresat' => $expiresat,
            'timecreated' => $now,
            'timemodified' => $now,
            'createdfromip' => getremoteaddr(false),
            'useragent' => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 255),
        ];
        $this->db->insert_record(self::TABLENAME, $record);

        $this->set_cookie($selector . ':' . $token, $expiresat);
    }

    /**
     * Delete the current browser remember token and cookie.
     *
     * @return void
     */
    public function delete_current_cookie_token(): void {
        $payload = $this->get_cookie_payload();
        if ($payload) {
            [$selector] = $payload;
            $this->db->delete_records(self::TABLENAME, ['selector' => $selector]);
        }

        $this->clear_cookie();
    }

    /**
     * Delete expired tokens.
     *
     * @return void
     */
    private function delete_expired_tokens(): void {
        $this->db->delete_records_select(self::TABLENAME, 'expiresat <= ?', [time()]);
    }

    /**
     * Parse the current remember cookie.
     *
     * @return array|null
     */
    private function get_cookie_payload(): ?array {
        $value = $_COOKIE[self::get_cookie_name()] ?? '';
        if (!is_string($value) || $value === '') {
            return null;
        }

        $parts = explode(':', $value, 2);
        if (count($parts) !== 2) {
            $this->clear_cookie();
            return null;
        }

        [$selector, $token] = $parts;
        if (!preg_match('/^[a-f0-9]{24}$/', $selector) || $token === '') {
            $this->clear_cookie();
            return null;
        }

        return [$selector, $token];
    }

    /**
     * Hash a validator token for storage.
     *
     * @param string $token
     * @return string
     */
    private static function hash_token(string $token): string {
        return hash('sha256', $token);
    }

    /**
     * Base64url-encode binary data.
     *
     * @param string $value
     * @return string
     */
    private static function base64url_encode(string $value): string {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /**
     * Set the remember cookie.
     *
     * @param string $value
     * @param int $expiresat
     * @return void
     */
    private function set_cookie(string $value, int $expiresat): void {
        setcookie(self::get_cookie_name(), $value, [
            'expires' => $expiresat,
            'path' => self::get_cookie_path(),
            'domain' => self::get_cookie_domain(),
            'secure' => is_moodle_cookie_secure(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        $_COOKIE[self::get_cookie_name()] = $value;
    }

    /**
     * Clear the remember cookie.
     *
     * @return void
     */
    private function clear_cookie(): void {
        setcookie(self::get_cookie_name(), '', [
            'expires' => time() - DAYSECS,
            'path' => self::get_cookie_path(),
            'domain' => self::get_cookie_domain(),
            'secure' => is_moodle_cookie_secure(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        unset($_COOKIE[self::get_cookie_name()]);
    }

    /**
     * Get the remember cookie name.
     *
     * @return string
     */
    private static function get_cookie_name(): string {
        global $CFG;

        return self::COOKIENAME . ($CFG->sessioncookie ?? '');
    }

    /**
     * Get cookie path consistent with current Moodle session cookies.
     *
     * @return string
     */
    private static function get_cookie_path(): string {
        global $CFG;

        $path = $CFG->sessioncookiepath ?? '';
        if ($path !== '') {
            return $path;
        }

        $path = parse_url($CFG->wwwroot, PHP_URL_PATH) ?: '/';
        return $path === '' ? '/' : $path;
    }

    /**
     * Get cookie domain consistent with current Moodle session cookies.
     *
     * @return string
     */
    private static function get_cookie_domain(): string {
        global $CFG;

        return $CFG->sessioncookiedomain ?? '';
    }
}
