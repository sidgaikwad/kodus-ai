import { authorizedFetch } from "@services/fetch";
import type {
    PublicKeyCredentialCreationOptionsJSON,
    RegistrationResponseJSON,
} from "@simplewebauthn/browser";

import { PASSKEYS_PATHS } from ".";
import type { Passkey } from "./types";

export const listPasskeys = async (): Promise<Passkey[]> =>
    (await authorizedFetch<Passkey[]>(PASSKEYS_PATHS.BASE)) ?? [];

export const getPasskeyRegistrationOptions = () =>
    authorizedFetch<PublicKeyCredentialCreationOptionsJSON>(
        PASSKEYS_PATHS.REGISTRATION_OPTIONS,
        { method: "POST", body: JSON.stringify({}) },
    );

export const verifyPasskeyRegistration = (params: {
    response: RegistrationResponseJSON;
    name?: string;
}) =>
    authorizedFetch<Passkey>(PASSKEYS_PATHS.REGISTRATION_VERIFY, {
        method: "POST",
        body: JSON.stringify(params),
    });

export const renamePasskey = (params: { passkeyId: string; name: string }) =>
    authorizedFetch<{ renamed: boolean }>(
        PASSKEYS_PATHS.ITEM(params.passkeyId),
        { method: "PATCH", body: JSON.stringify({ name: params.name }) },
    );

export const deletePasskey = (passkeyId: string) =>
    authorizedFetch<{ deleted: boolean }>(PASSKEYS_PATHS.ITEM(passkeyId), {
        method: "DELETE",
    });
