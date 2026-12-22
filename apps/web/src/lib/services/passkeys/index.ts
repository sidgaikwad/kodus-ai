import { pathToApiUrl } from "src/core/utils/helpers";

export const PASSKEYS_PATHS = {
    BASE: pathToApiUrl("/auth/passkeys"),
    ITEM: (passkeyId: string) => pathToApiUrl(`/auth/passkeys/${passkeyId}`),
    REGISTRATION_OPTIONS: pathToApiUrl("/auth/passkeys/registration/options"),
    REGISTRATION_VERIFY: pathToApiUrl("/auth/passkeys/registration/verify"),
} as const;
