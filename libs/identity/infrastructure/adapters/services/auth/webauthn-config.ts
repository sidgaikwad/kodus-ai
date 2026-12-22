/**
 * Who passkeys are issued for (the WebAuthn "relying party"). A passkey only
 * works on the site it was made for, so the ID and origin must match the
 * address the web app is served from: by default the host and origin of
 * API_FRONTEND_URL, which is what self-hosted installs already set.
 */
export interface WebAuthnRelyingParty {
    rpName: string;
    rpID: string;
    origin: string;
}

export const WEBAUTHN_RP_NAME = 'Kodus';

export function resolveWebAuthnRelyingParty(
    env: NodeJS.ProcessEnv = process.env,
): WebAuthnRelyingParty {
    const originSource =
        env.API_WEBAUTHN_ORIGIN?.trim() || env.API_FRONTEND_URL?.trim();
    if (!originSource) {
        throw new Error(
            'Passkeys need API_FRONTEND_URL (or API_WEBAUTHN_ORIGIN) to be set',
        );
    }

    const origin = new URL(originSource).origin;
    const host = new URL(origin).hostname;
    const rpID = (env.API_WEBAUTHN_RP_ID?.trim() || host).toLowerCase();

    // The browser refuses an RP ID that is not the page's host or a parent
    // domain of it; fail here with a clear message instead.
    if (host !== rpID && !host.endsWith(`.${rpID}`)) {
        throw new Error(
            `API_WEBAUTHN_RP_ID (${rpID}) must be ${host} or a parent domain of it`,
        );
    }

    return { rpName: WEBAUTHN_RP_NAME, rpID, origin };
}
