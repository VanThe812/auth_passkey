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
 * Manage passkeys for the current user.
 *
 * @package    auth_passkey
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

require_once(__DIR__ . '/../../config.php');

require_login(null, false);
if (isguestuser()) {
    throw new moodle_exception('error:permissiondenied', 'auth_passkey');
}

$context = context_user::instance($USER->id);
require_capability('auth/passkey:manageownpasskeys', $context);

if (!\auth_passkey\helper::is_supported_user($USER)) {
    throw new moodle_exception('error:unsupporteduser', 'auth_passkey');
}

$revoke = optional_param('revoke', 0, PARAM_INT);
$notice = optional_param('notice', '', PARAM_ALPHA);

$repo = new \auth_passkey\credential_repository();
if ($revoke && confirm_sesskey()) {
    if ($repo->revoke_credential($revoke, $USER->id)) {
        redirect(new moodle_url('/auth/passkey/manage.php', ['notice' => 'revoked']));
    }
    throw new moodle_exception('error:revokefailed', 'auth_passkey');
}

$PAGE->set_context($context);
$PAGE->set_url('/auth/passkey/manage.php');
$PAGE->set_pagelayout('standard');
$PAGE->set_title(get_string('manageheading', 'auth_passkey'));
$PAGE->set_heading(get_string('manageheading', 'auth_passkey'));

$PAGE->requires->js_call_amd('auth_passkey/register', 'initManage', [json_encode([
    'beginRegistrationUrl' => (new moodle_url('/auth/passkey/ajax.php'))->out(false),
    'manageUrl' => (new moodle_url('/auth/passkey/manage.php'))->out(false),
    'sesskey' => sesskey(),
    'strings' => [
        'nameDefault' => get_string('prompt:namedefault', 'auth_passkey'),
        'browserNotSupported' => get_string('error:browsernotsupported', 'auth_passkey'),
    ],
])]);

$credentials = $repo->get_active_credentials_for_user($USER->id);

echo $OUTPUT->header();
echo $OUTPUT->heading(get_string('manageheading', 'auth_passkey'));
echo html_writer::tag('p', get_string('manageintro', 'auth_passkey'));

if ($notice === 'revoked') {
    echo $OUTPUT->notification(get_string('notice:revoked', 'auth_passkey'), \core\output\notification::NOTIFY_SUCCESS);
}

echo html_writer::start_div('auth-passkey-manage', ['style' => 'max-width:840px;']);
echo html_writer::tag('label', get_string('label', 'auth_passkey'), ['for' => 'auth-passkey-label', 'class' => 'font-weight-bold']);
echo html_writer::div(
    html_writer::empty_tag('input', [
        'type' => 'text',
        'id' => 'auth-passkey-label',
        'class' => 'form-control',
        'placeholder' => get_string('labelplaceholder', 'auth_passkey'),
        'style' => 'max-width:420px;',
    ]) .
    html_writer::tag('button', get_string('createbutton', 'auth_passkey'), [
        'type' => 'button',
        'id' => 'auth-passkey-manage-create',
        'class' => 'btn btn-primary',
    ]),
    '',
    ['style' => 'display:flex;gap:12px;align-items:end;flex-wrap:wrap;margin:16px 0 24px;'],
);

if (empty($credentials)) {
    echo html_writer::tag('p', get_string('nopathkeys', 'auth_passkey'));
} else {
    $table = new html_table();
    $table->head = [
        get_string('table:label', 'auth_passkey'),
        get_string('table:created', 'auth_passkey'),
        get_string('table:lastused', 'auth_passkey'),
        get_string('table:actions', 'auth_passkey'),
    ];
    foreach ($credentials as $credential) {
        $revokeurl = new moodle_url('/auth/passkey/manage.php');
        $form = html_writer::start_tag('form', [
            'action' => $revokeurl->out(false),
            'method' => 'post',
            'style' => 'margin:0;',
        ]);
        $form .= html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'sesskey', 'value' => sesskey()]);
        $form .= html_writer::empty_tag('input', ['type' => 'hidden', 'name' => 'revoke', 'value' => $credential->id]);
        $form .= html_writer::tag('button', get_string('revokebutton', 'auth_passkey'), [
            'type' => 'submit',
            'class' => 'btn btn-secondary btn-sm',
        ]);
        $form .= html_writer::end_tag('form');

        $table->data[] = [
            format_string($credential->label, true, ['context' => $context]),
            userdate($credential->timecreated),
            $credential->lastused ? userdate($credential->lastused) : '-',
            $form,
        ];
    }
    echo html_writer::table($table);
}
echo html_writer::end_div();
echo $OUTPUT->footer();
