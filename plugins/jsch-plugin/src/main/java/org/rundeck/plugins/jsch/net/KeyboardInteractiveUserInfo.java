/*
 * Copyright 2016 SimplifyOps, Inc. (http://simplifyops.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.rundeck.plugins.jsch.net;

import com.dtolabs.rundeck.plugins.PluginLogger;
import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;
import org.apache.tools.ant.Project;

/**
 * UserInfo implementation for SSH keyboard-interactive authentication,
 * supporting password + TOTP (time-based one-time password) challenge-response.
 *
 * <p>TOTP can be supplied in two ways:
 * <ul>
 *   <li><b>Pre-computed code</b> ({@code totpCode}) — a 6-digit code already calculated
 *       by the caller (e.g. from a job secure option).</li>
 *   <li><b>Raw secret</b> ({@code totpSecret}) — the base32-encoded shared secret stored
 *       in Rundeck key storage. The current TOTP code is generated automatically via
 *       {@link TotpGenerator} each time a non-password challenge is received, ensuring
 *       a fresh code even if the SSH handshake takes a few seconds.</li>
 * </ul>
 *
 * <p>When both are supplied the secret takes priority. When neither is set, all
 * challenges are answered with the password (covers servers that require
 * keyboard-interactive for password-only auth).
 *
 * <p>Challenge dispatch rules (case-insensitive prompt text matching):
 * <ol>
 *   <li>Prompts containing "password" → SSH password.</li>
 *   <li>All other prompts → TOTP code (derived from secret or pre-computed code),
 *       falling back to the password when no TOTP is configured.</li>
 * </ol>
 */
public class KeyboardInteractiveUserInfo implements UserInfo, UIKeyboardInteractive {

    private final String password;
    /** Pre-computed TOTP code (from a secure job option). May be null. */
    private final String totpCode;
    /** Raw base32-encoded TOTP shared secret (from key storage). May be null. */
    private final String totpSecret;
    private final PluginLogger logger;

    /**
     * Constructor for password + optional pre-computed TOTP code.
     *
     * @param password SSH password
     * @param totpCode 6-digit TOTP code from a secure option; may be null
     * @param logger   plugin logger; may be null
     */
    public KeyboardInteractiveUserInfo(String password, String totpCode, PluginLogger logger) {
        this(password, totpCode, null, logger);
    }

    /**
     * Constructor for password + TOTP secret (code is auto-generated from the secret).
     *
     * @param password   SSH password
     * @param totpCode   pre-computed TOTP code; used only when {@code totpSecret} is null
     * @param totpSecret base32-encoded TOTP shared secret; takes priority over {@code totpCode}
     * @param logger     plugin logger; may be null
     */
    public KeyboardInteractiveUserInfo(
            String password,
            String totpCode,
            String totpSecret,
            PluginLogger logger
    ) {
        this.password   = password;
        this.totpCode   = totpCode;
        this.totpSecret = totpSecret;
        this.logger     = logger;
    }

    /**
     * Respond to keyboard-interactive challenges sent by the SSH server.
     *
     * <p>Password prompts receive the SSH password. All other prompts receive the
     * current TOTP code (generated from the secret if provided, otherwise the
     * pre-computed code), falling back to the password when no TOTP is configured.
     */
    @Override
    public String[] promptKeyboardInteractive(
            String destination,
            String name,
            String instruction,
            String[] prompt,
            boolean[] echo
    ) {
        if (prompt == null || prompt.length == 0) {
            return new String[0];
        }
        if (logger != null) {
            logger.log(
                    Project.MSG_DEBUG,
                    "keyboard-interactive challenge from " + destination
                    + ": name=" + name
                    + ", prompts=" + prompt.length
            );
        }
        String[] responses = new String[prompt.length];
        for (int i = 0; i < prompt.length; i++) {
            if (isPasswordPrompt(prompt[i])) {
                responses[i] = password != null ? password : "";
            } else {
                responses[i] = getTotpResponse(prompt[i], i);
            }
        }
        return responses;
    }

    /**
     * Resolve the TOTP response for a non-password challenge prompt.
     *
     * <p>Priority: secret (auto-generate) > pre-computed code > password fallback.
     */
    private String getTotpResponse(String promptText, int promptIndex) {
        if (totpSecret != null) {
            try {
                String code = TotpGenerator.generate(totpSecret);
                if (logger != null) {
                    logger.log(
                            Project.MSG_DEBUG,
                            "keyboard-interactive: generated TOTP code from secret for prompt["
                            + promptIndex + "]: " + promptText.trim()
                    );
                }
                return code;
            } catch (Exception e) {
                if (logger != null) {
                    logger.log(
                            Project.MSG_ERR,
                            "keyboard-interactive: failed to generate TOTP from secret: " + e.getMessage()
                    );
                }
                // fall through to pre-computed code or password fallback
            }
        }
        if (totpCode != null) {
            if (logger != null) {
                logger.log(
                        Project.MSG_DEBUG,
                        "keyboard-interactive: using pre-computed TOTP code for prompt["
                        + promptIndex + "]: " + promptText.trim()
                );
            }
            return totpCode;
        }
        // No TOTP configured — covers servers that use keyboard-interactive for password-only auth
        if (logger != null) {
            logger.log(
                    Project.MSG_DEBUG,
                    "keyboard-interactive: no TOTP configured, using password fallback for prompt["
                    + promptIndex + "]: " + promptText.trim()
            );
        }
        return password != null ? password : "";
    }

    /**
     * Returns true when the prompt text looks like a password prompt.
     */
    private static boolean isPasswordPrompt(String prompt) {
        return prompt != null && prompt.toLowerCase().contains("password");
    }

    // ---- UserInfo ----

    @Override
    public String getPassphrase() {
        return null;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public boolean promptPassword(String message) {
        return true;
    }

    @Override
    public boolean promptPassphrase(String message) {
        return false;
    }

    /** Always trust the host key (mirrors Ant SSHBase trust=true behaviour). */
    @Override
    public boolean promptYesNo(String message) {
        return true;
    }

    @Override
    public void showMessage(String message) {
        if (logger != null) {
            logger.log(Project.MSG_DEBUG, "SSH message: " + message);
        }
    }
}
