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
 * Passkey registration flows for prompt and manage page.
 *
 * @module     auth_passkey/register
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define(['auth_passkey/utils'], function(utils) {
    const postAction = async function(url, params) {
        const response = await fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
            },
            credentials: 'same-origin',
            body: new URLSearchParams(params)
        });
        return response.json();
    };

    const runRegistration = async function(config, label) {
        if (!utils.supportsWebAuthn() || !navigator.credentials.create) {
            throw new Error(config.strings.browserNotSupported);
        }

        const begin = await postAction(config.beginRegistrationUrl, {
            action: 'begin_registration',
            sesskey: config.sesskey
        });
        if (!begin.success) {
            throw new Error(begin.message || config.strings.browserNotSupported);
        }

        const options = begin.options;
        utils.recursiveBase64StrToArrayBuffer(options);
        const credential = await navigator.credentials.create(options);
        const finish = await postAction(config.beginRegistrationUrl, {
            action: 'finish_registration',
            sesskey: config.sesskey,
            requestid: begin.requestid,
            label: label,
            response: JSON.stringify(utils.serializeRegistration(credential))
        });
        if (!finish.success) {
            throw new Error(finish.message || '');
        }

        return finish;
    };

    return {
        initPrompt: function(config) {
            config = typeof config === 'string' ? JSON.parse(config) : config;

            const root = document.getElementById('auth-passkey-prompt');
            if (!root) {
                return;
            }

            if (!utils.supportsWebAuthn()) {
                root.remove();
                return;
            }

            const createButton = document.getElementById('auth-passkey-prompt-create');
            const dismissButton = document.getElementById('auth-passkey-prompt-dismiss');

            createButton.addEventListener('click', async function() {
                const label = window.prompt(config.strings.namePrompt, config.strings.nameDefault || '');
                if (label === null) {
                    return;
                }

                try {
                    await runRegistration(config, label || config.strings.nameDefault);
                    window.location.reload();
                } catch (error) {
                    window.alert(error.message || '');
                }
            });

            dismissButton.addEventListener('click', async function() {
                await postAction(config.beginRegistrationUrl, {
                    action: 'dismiss_prompt',
                    sesskey: config.sesskey
                });
                root.remove();
            });
        },

        initManage: function(config) {
            config = typeof config === 'string' ? JSON.parse(config) : config;

            const button = document.getElementById('auth-passkey-manage-create');
            const input = document.getElementById('auth-passkey-label');
            if (!button || !input) {
                return;
            }

            button.addEventListener('click', async function() {
                const label = input.value.trim() || config.strings.nameDefault;
                button.disabled = true;
                try {
                    await runRegistration(config, label);
                    window.location = config.manageUrl;
                } catch (error) {
                    window.alert(error.message || '');
                } finally {
                    button.disabled = false;
                }
            });
        }
    };
});
