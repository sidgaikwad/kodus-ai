"use client";

import { useCallback, useRef, useState, useSyncExternalStore } from "react";
import { useSearchParams } from "next/navigation";
import { Button } from "@components/ui/button";
import { toast } from "@components/ui/toaster/use-toast";
import {
    browserSupportsWebAuthn,
    browserSupportsWebAuthnAutofill,
    startAuthentication,
} from "@simplewebauthn/browser";
import { KeyRoundIcon } from "lucide-react";
import { signIn } from "next-auth/react";
import { getPasskeySignInOptions } from "src/lib/auth/fetchers";
import { AuthProviders } from "src/lib/auth/types";

/** The user closed the passkey prompt, or a newer prompt replaced it. */
const isCancelled = (error: unknown) => {
    const e = error as { name?: string; code?: string } | undefined;
    return (
        e?.name === "NotAllowedError" ||
        e?.name === "AbortError" ||
        e?.code === "ERROR_CEREMONY_ABORTED"
    );
};

/**
 * One passkey sign-in: the API's challenge, signed on the device, checked by
 * the `passkey` NextAuth provider. With `autofill`, the browser offers the
 * passkeys in the email field's suggestions instead of opening a dialog.
 */
async function signInWithPasskey(opts: {
    autofill: boolean;
    redirectTo: string;
}): Promise<"signed-in" | "refused"> {
    const optionsJSON = await getPasskeySignInOptions();
    const response = await startAuthentication({
        optionsJSON,
        useBrowserAutofill: opts.autofill,
    });

    const result = await signIn(AuthProviders.PASSKEY, {
        response: JSON.stringify(response),
        redirect: false,
    });
    if (!result || result.error) return "refused";

    // A full navigation, so the new session is read on the next page.
    window.location.assign(opts.redirectTo);
    return "signed-in";
}

const refusedToast = () =>
    toast({
        title: "Passkey sign-in failed",
        description:
            "This passkey isn't linked to an active Kodus account. Sign in another way, then add a passkey from your account menu.",
        variant: "danger",
    });

const useRedirectTo = () => useSearchParams().get("callbackUrl") ?? "/";

// Browser support never changes while the page is open; on the server (and
// during hydration) the button stays hidden.
const noSubscription = () => () => undefined;
const useSupportsPasskeys = () =>
    useSyncExternalStore(noSubscription, browserSupportsWebAuthn, () => false);

export function PasskeySignInButton() {
    const redirectTo = useRedirectTo();
    const supported = useSupportsPasskeys();
    const [isSigningIn, setIsSigningIn] = useState(false);

    const handleClick = useCallback(async () => {
        setIsSigningIn(true);
        try {
            const outcome = await signInWithPasskey({
                autofill: false,
                redirectTo,
            });
            if (outcome === "refused") refusedToast();
        } catch (error) {
            if (!isCancelled(error)) refusedToast();
        } finally {
            setIsSigningIn(false);
        }
    }, [redirectTo]);

    if (!supported) return null;

    return (
        <Button
            size="lg"
            type="button"
            variant="helper"
            className="w-full"
            onClick={handleClick}
            disabled={isSigningIn}
            loading={isSigningIn}
            leftIcon={<KeyRoundIcon />}>
            Sign in with a passkey
        </Button>
    );
}

/**
 * Starts passkey autofill the first time the email field is focused, so the
 * browser can suggest saved passkeys there. It waits for the focus rather
 * than the page load: no challenge is requested for visitors who never use
 * the form.
 */
export function usePasskeyAutofill() {
    const redirectTo = useRedirectTo();
    const started = useRef(false);

    return useCallback(async () => {
        if (started.current) return;
        started.current = true;
        try {
            if (!(await browserSupportsWebAuthnAutofill())) return;
            const outcome = await signInWithPasskey({
                autofill: true,
                redirectTo,
            });
            if (outcome === "refused") refusedToast();
        } catch (error) {
            if (!isCancelled(error)) refusedToast();
        } finally {
            started.current = false;
        }
    }, [redirectTo]);
}
