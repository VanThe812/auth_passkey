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
 * Language strings for auth_passkey.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

$string['pluginname'] = 'Passkey';
$string['pluginname_desc'] = 'Allows eligible local Moodle accounts to add and use passkeys alongside their existing username/password login.';
$string['passkey'] = 'Passkey';
$string['loginbutton'] = 'Sign in with a passkey';
$string['loginintro'] = 'Use your device passkey instead of typing a password.';
$string['manage'] = 'Manage passkeys';
$string['manageheading'] = 'Manage your passkeys';
$string['manageintro'] = 'Add a passkey for this account and revoke passkeys you no longer trust.';
$string['createbutton'] = 'Create passkey';
$string['revokebutton'] = 'Revoke';
$string['nopathkeys'] = 'You have not added any passkeys yet.';
$string['label'] = 'Passkey name';
$string['labelplaceholder'] = 'This device';
$string['table:label'] = 'Passkey';
$string['table:created'] = 'Created';
$string['table:lastused'] = 'Last used';
$string['table:actions'] = 'Actions';
$string['notice:created'] = 'Passkey created successfully.';
$string['notice:revoked'] = 'Passkey revoked.';
$string['notice:prompttitle'] = 'Use a passkey next time';
$string['notice:promptbody'] = 'Set up a passkey on this device so you can sign in faster without replacing your password.';
$string['notice:promptdismiss'] = 'Maybe later';
$string['notice:promptcreate'] = 'Create a passkey';
$string['settings:userverification'] = 'User verification';
$string['settings:userverification_help'] = 'Controls whether the authenticator should verify the user with biometrics or a PIN.';
$string['settings:promptcooldowndays'] = 'Prompt cooldown (days)';
$string['settings:promptcooldowndays_help'] = 'How long to wait before prompting the same user to set up a passkey again after dismissal.';
$string['settings:rememberloginenabled'] = 'Keep users signed in';
$string['settings:rememberloginenabled_help'] = 'Store a secure remember-login cookie so eligible users can come back without entering their password again on the same device.';
$string['settings:rememberlogindays'] = 'Remember-login lifetime (days)';
$string['settings:rememberlogindays_help'] = 'How many days a remember-login cookie stays valid before the user must sign in again.';
$string['userverification:required'] = 'Required';
$string['userverification:preferred'] = 'Preferred';
$string['userverification:discouraged'] = 'Discouraged';
$string['error:loginfailed'] = 'Passkey sign-in failed. Try again or use your password.';
$string['error:unsupporteduser'] = 'This account cannot use passkeys yet.';
$string['error:missinglabel'] = 'Enter a name for this passkey.';
$string['error:missingresponse'] = 'Missing passkey response.';
$string['error:invalidrequest'] = 'The passkey request is invalid or has expired.';
$string['error:browsernotsupported'] = 'Your browser does not support passkeys.';
$string['error:credentialexists'] = 'This passkey has already been added to your account.';
$string['error:credentialnotfound'] = 'Passkey not found.';
$string['error:permissiondenied'] = 'You do not have permission to manage passkeys for this account.';
$string['error:registrationfailed'] = 'Passkey registration failed. Try again.';
$string['error:revokefailed'] = 'Unable to revoke this passkey.';
$string['privacy:metadata:auth_passkey_credentials'] = 'Stored passkeys linked to a user account.';
$string['privacy:metadata:auth_passkey_credentials:userid'] = 'The user who owns the passkey.';
$string['privacy:metadata:auth_passkey_credentials:credentialid'] = 'The credential identifier returned by the authenticator.';
$string['privacy:metadata:auth_passkey_credentials:credentialidhash'] = 'A hash of the credential identifier used for lookup.';
$string['privacy:metadata:auth_passkey_credentials:credentialpublickey'] = 'The public key used to verify passkey assertions.';
$string['privacy:metadata:auth_passkey_credentials:userhandlehash'] = 'A hash of the opaque user handle associated with the passkey.';
$string['privacy:metadata:auth_passkey_credentials:label'] = 'The user-defined name of the passkey.';
$string['privacy:metadata:auth_passkey_credentials:aaguid'] = 'Authenticator model identifier, when supplied.';
$string['privacy:metadata:auth_passkey_credentials:transports'] = 'Transport hints reported during passkey registration.';
$string['privacy:metadata:auth_passkey_credentials:signcounter'] = 'The latest signature counter seen for the passkey.';
$string['privacy:metadata:auth_passkey_credentials:lastused'] = 'When the passkey was last used successfully.';
$string['privacy:metadata:auth_passkey_credentials:timecreated'] = 'When the passkey was created.';
$string['privacy:metadata:auth_passkey_credentials:timemodified'] = 'When the passkey record was last updated.';
$string['privacy:metadata:auth_passkey_credentials:createdfromip'] = 'The IP address used when the passkey was created.';
$string['privacy:metadata:auth_passkey_credentials:revoked'] = 'Whether the passkey has been revoked.';
$string['privacy:metadata:auth_passkey_remember_tokens'] = 'Persistent remember-login tokens linked to a user account.';
$string['privacy:metadata:auth_passkey_remember_tokens:userid'] = 'The user who owns the remember-login token.';
$string['privacy:metadata:auth_passkey_remember_tokens:selector'] = 'The public selector used to look up a remember-login token.';
$string['privacy:metadata:auth_passkey_remember_tokens:tokenhash'] = 'A hash of the secret remember-login token stored in the user cookie.';
$string['privacy:metadata:auth_passkey_remember_tokens:expiresat'] = 'When the remember-login token expires.';
$string['privacy:metadata:auth_passkey_remember_tokens:timecreated'] = 'When the remember-login token was created.';
$string['privacy:metadata:auth_passkey_remember_tokens:timemodified'] = 'When the remember-login token was last updated.';
$string['privacy:metadata:auth_passkey_remember_tokens:createdfromip'] = 'The IP address used when the remember-login token was created.';
$string['privacy:metadata:auth_passkey_remember_tokens:useragent'] = 'The browser user agent recorded when the remember-login token was created.';
$string['privacy:metadata:preference:promptdismisseduntil'] = 'The timestamp until which passkey setup prompts are suppressed.';
$string['prompt:name'] = 'Name this passkey';
$string['prompt:namedefault'] = 'This device';
$string['auth_passkey:manageownpasskeys'] = 'Manage your own passkeys';
