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
 * Utility functions for auth_passkey WebAuthn flows.
 *
 * @module     auth_passkey/utils
 * @copyright  2026
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

define([], function() {
    const prefix = '=?BINARY?B?';
    const suffix = '?=';

    return {
        recursiveBase64StrToArrayBuffer: function(obj) {
            if (typeof obj !== 'object' || obj === null) {
                return;
            }

            for (const key in obj) {
                if (!Object.prototype.hasOwnProperty.call(obj, key)) {
                    continue;
                }

                if (typeof obj[key] === 'string' &&
                        obj[key].substring(0, prefix.length) === prefix &&
                        obj[key].substring(obj[key].length - suffix.length) === suffix) {
                    let str = obj[key].substring(prefix.length, obj[key].length - suffix.length);
                    const binaryString = window.atob(str);
                    const bytes = new Uint8Array(binaryString.length);
                    for (let i = 0; i < binaryString.length; i++) {
                        bytes[i] = binaryString.charCodeAt(i);
                    }
                    obj[key] = bytes.buffer;
                } else if (typeof obj[key] === 'object') {
                    this.recursiveBase64StrToArrayBuffer(obj[key]);
                }
            }
        },

        arrayBufferToBase64: function(buffer) {
            let binary = '';
            const bytes = new Uint8Array(buffer);
            for (let i = 0; i < bytes.byteLength; i++) {
                binary += String.fromCharCode(bytes[i]);
            }
            return window.btoa(binary);
        },

        serializeAssertion: function(credential) {
            return {
                id: credential.rawId ? this.arrayBufferToBase64(credential.rawId) : null,
                clientDataJSON: credential.response.clientDataJSON ?
                    this.arrayBufferToBase64(credential.response.clientDataJSON) : null,
                authenticatorData: credential.response.authenticatorData ?
                    this.arrayBufferToBase64(credential.response.authenticatorData) : null,
                signature: credential.response.signature ?
                    this.arrayBufferToBase64(credential.response.signature) : null,
                userHandle: credential.response.userHandle ?
                    this.arrayBufferToBase64(credential.response.userHandle) : null,
            };
        },

        serializeRegistration: function(credential) {
            return {
                transports: credential.response.getTransports ? credential.response.getTransports() : null,
                clientDataJSON: credential.response.clientDataJSON ?
                    this.arrayBufferToBase64(credential.response.clientDataJSON) : null,
                attestationObject: credential.response.attestationObject ?
                    this.arrayBufferToBase64(credential.response.attestationObject) : null,
            };
        },

        supportsWebAuthn: function() {
            return Boolean(window.PublicKeyCredential && navigator.credentials);
        }
    };
});
