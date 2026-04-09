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
 * Login page passkey integration.
 *
 * @module     auth_passkey/login
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define(['auth_passkey/utils'], function(utils) {
    let conditionalAbortController = null;

    const createHiddenInput = function(form, name) {
        let input = form.querySelector('input[name="' + name + '"]');
        if (!input) {
            input = document.createElement('input');
            input.type = 'hidden';
            input.name = name;
            form.appendChild(input);
        }
        return input;
    };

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

    const appendWebAuthnAutocomplete = function(input) {
        const current = (input.getAttribute('autocomplete') || 'username').trim();
        if (current.indexOf('webauthn') === -1) {
            input.setAttribute('autocomplete', current + ' webauthn');
        }
    };

    const submitCredential = function(form, requestid, credential) {
        createHiddenInput(form, 'auth_passkey_action').value = 'finish_login';
        createHiddenInput(form, 'auth_passkey_requestid').value = requestid;
        createHiddenInput(form, 'auth_passkey_response').value = JSON.stringify(utils.serializeAssertion(credential));
        form.submit();
    };

    const beginPasskeyLogin = async function(config, form, conditional) {
        const logintoken = form.querySelector('input[name="logintoken"]');
        if (!logintoken || !logintoken.value) {
            throw new Error(config.errorMessage);
        }

        const begin = await postAction(config.beginLoginUrl, {
            action: 'begin_login',
            logintoken: logintoken.value
        });
        if (!begin.success) {
            throw new Error(begin.message || config.errorMessage);
        }

        const options = begin.options;
        utils.recursiveBase64StrToArrayBuffer(options);
        if (conditional) {
            conditionalAbortController = new AbortController();
            options.mediation = 'conditional';
            options.signal = conditionalAbortController.signal;
        }

        const credential = await navigator.credentials.get(options);
        if (credential) {
            submitCredential(form, begin.requestid, credential);
        }
    };

    const installVisibleButton = function(form, submitButton, config) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-outline-secondary btn-block btn-lg p-2';
        button.id = 'auth-passkey-login-button';
        button.textContent = config.buttonLabel;
        button.style.marginTop = '12px';
        button.addEventListener('click', async function(e) {
            e.preventDefault();
            if (conditionalAbortController) {
                conditionalAbortController.abort();
            }

            try {
                await beginPasskeyLogin(config, form, false);
            } catch (error) {
                window.alert(error.message || config.errorMessage);
            }
        });

        if (submitButton && submitButton.parentNode) {
            submitButton.parentNode.appendChild(button);
        } else {
            form.appendChild(button);
        }
    };

    return {
        init: async function(config) {
            config = typeof config === 'string' ? JSON.parse(config) : config;

            const form = document.getElementById('login');
            if (!form || !utils.supportsWebAuthn()) {
                return;
            }

            const usernameInput = form.querySelector('input[name="username"]');
            const submitButton = form.querySelector('button[type="submit"], input[type="submit"]');
            if (usernameInput) {
                appendWebAuthnAutocomplete(usernameInput);
            }

            installVisibleButton(form, submitButton, config);
            form.addEventListener('submit', function() {
                if (conditionalAbortController) {
                    conditionalAbortController.abort();
                }
            });

            if (window.PublicKeyCredential &&
                    typeof window.PublicKeyCredential.isConditionalMediationAvailable === 'function') {
                try {
                    const available = await window.PublicKeyCredential.isConditionalMediationAvailable();
                    if (available) {
                        beginPasskeyLogin(config, form, true).catch(function() {
                            return;
                        });
                    }
                } catch (error) {
                    return;
                }
            }
        }
    };
});
