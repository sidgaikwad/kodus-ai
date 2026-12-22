"use client";

import { useState, useSyncExternalStore } from "react";
import { Badge } from "@components/ui/badge";
import { Button } from "@components/ui/button";
import {
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
} from "@components/ui/card";
import { ConfirmModal } from "@components/ui/confirm-modal";
import {
    Dialog,
    DialogContent,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from "@components/ui/dialog";
import { FormControl } from "@components/ui/form-control";
import { Input } from "@components/ui/input";
import { Page } from "@components/ui/page";
import {
    Table,
    TableBody,
    TableCell,
    TableContainer,
    TableHead,
    TableHeader,
    TableRow,
} from "@components/ui/table";
import { toast } from "@components/ui/toaster/use-toast";
import {
    deletePasskey,
    getPasskeyRegistrationOptions,
    listPasskeys,
    renamePasskey,
    verifyPasskeyRegistration,
} from "@services/passkeys/fetch";
import type { Passkey } from "@services/passkeys/types";
import {
    browserSupportsWebAuthn,
    startRegistration,
} from "@simplewebauthn/browser";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { formatDistanceToNow } from "date-fns";
import { KeyRoundIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";

const PASSKEYS_QUERY_KEY = ["account", "passkeys"] as const;
const NAME_MAX_LENGTH = 100;

const noSubscription = () => () => undefined;
const useSupportsPasskeys = () =>
    useSyncExternalStore(noSubscription, browserSupportsWebAuthn, () => false);

/** A starting name for a new passkey, from the device it is made on. */
const deviceName = () => {
    const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
    if (/iPhone/i.test(ua)) return "iPhone";
    if (/iPad/i.test(ua)) return "iPad";
    if (/Android/i.test(ua)) return "Android";
    if (/Macintosh|Mac OS X/i.test(ua)) return "Mac";
    if (/Windows/i.test(ua)) return "Windows";
    if (/Linux/i.test(ua)) return "Linux";
    return "Passkey";
};

const errorCode = (error: unknown) =>
    (error as { code?: string; name?: string } | undefined) ?? {};

const formatDate = (value: string | null, empty: string) =>
    value ? formatDistanceToNow(new Date(value), { addSuffix: true }) : empty;

export function SecurityPage() {
    const supported = useSupportsPasskeys();
    const queryClient = useQueryClient();
    const [toRename, setToRename] = useState<Passkey | null>(null);
    const [newName, setNewName] = useState("");
    const [toDelete, setToDelete] = useState<Passkey | null>(null);

    const passkeys = useQuery({
        queryKey: PASSKEYS_QUERY_KEY,
        queryFn: listPasskeys,
    });
    const refresh = () =>
        queryClient.invalidateQueries({ queryKey: PASSKEYS_QUERY_KEY });

    const addPasskey = useMutation({
        mutationFn: async () => {
            const optionsJSON = await getPasskeyRegistrationOptions();
            const response = await startRegistration({ optionsJSON });
            return verifyPasskeyRegistration({ response, name: deviceName() });
        },
        onSuccess: async () => {
            toast({
                variant: "success",
                title: "Passkey added",
                description:
                    "You can now sign in with it from the sign-in page.",
            });
            await refresh();
        },
        onError: (error) => {
            const { code, name } = errorCode(error);
            if (name === "NotAllowedError" || code === "ERROR_CEREMONY_ABORTED")
                return; // closed the prompt
            toast({
                variant: "danger",
                title: "Couldn't add the passkey",
                description:
                    code === "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED"
                        ? "This device or password manager already has a passkey for your account."
                        : "Try again, or use another device or password manager.",
            });
        },
    });

    const rename = useMutation({
        mutationFn: renamePasskey,
        onSuccess: async () => {
            setToRename(null);
            await refresh();
        },
        onError: () =>
            toast({ variant: "danger", title: "Couldn't rename the passkey" }),
    });

    const remove = useMutation({
        mutationFn: deletePasskey,
        onSuccess: async () => {
            toast({ variant: "success", title: "Passkey removed" });
            setToDelete(null);
            await refresh();
        },
        onError: () =>
            toast({ variant: "danger", title: "Couldn't remove the passkey" }),
    });

    const list = passkeys.data ?? [];
    const trimmedName = newName.trim();

    return (
        <Page.Root>
            <Page.Header>
                <Page.TitleContainer>
                    <Page.Title className="text-balance">Security</Page.Title>
                    <Page.Description className="text-pretty">
                        Settings for how you sign in to Kodus.
                    </Page.Description>
                </Page.TitleContainer>
            </Page.Header>

            <Page.Content className="flex flex-col gap-6">
                <Card color="lv1" className="max-w-3xl">
                    <CardHeader className="flex-row items-start justify-between gap-4">
                        <div className="flex flex-col gap-1.5">
                            <CardTitle className="text-balance">
                                Passkeys
                            </CardTitle>
                            <CardDescription className="text-pretty">
                                Sign in with your fingerprint, face, device PIN
                                or password manager instead of a password. A
                                passkey only works on this site and cannot be
                                phished.
                            </CardDescription>
                        </div>
                        {supported && (
                            <Button
                                size="md"
                                variant="primary"
                                leftIcon={<PlusIcon />}
                                loading={addPasskey.isPending}
                                onClick={() => addPasskey.mutate()}>
                                Add a passkey
                            </Button>
                        )}
                    </CardHeader>

                    <CardContent className="flex flex-col gap-4">
                        {!supported && (
                            <p className="text-text-secondary text-sm">
                                This browser does not support passkeys. Open
                                this page in a current version of Chrome,
                                Safari, Edge or Firefox to add one.
                            </p>
                        )}

                        {passkeys.isError && (
                            <p className="text-danger text-sm">
                                Could not load your passkeys. Refresh the page
                                to try again.
                            </p>
                        )}

                        {passkeys.isSuccess && list.length === 0 && (
                            <p className="text-text-secondary text-sm">
                                You have no passkeys yet.
                            </p>
                        )}

                        {list.length > 0 && (
                            <TableContainer>
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead>Name</TableHead>
                                            <TableHead>Added</TableHead>
                                            <TableHead>Last used</TableHead>
                                            <TableHead className="w-24" />
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {list.map((passkey) => (
                                            <TableRow key={passkey.id}>
                                                <TableCell>
                                                    <div className="flex items-center gap-2">
                                                        <KeyRoundIcon className="text-text-tertiary size-4 shrink-0" />
                                                        <span className="truncate">
                                                            {passkey.name}
                                                        </span>
                                                        <Badge
                                                            size="xs"
                                                            variant="helper">
                                                            {passkey.deviceType ===
                                                            "multiDevice"
                                                                ? "Synced"
                                                                : "This device only"}
                                                        </Badge>
                                                    </div>
                                                </TableCell>
                                                <TableCell className="text-text-secondary">
                                                    {formatDate(
                                                        passkey.createdAt,
                                                        "-",
                                                    )}
                                                </TableCell>
                                                <TableCell className="text-text-secondary">
                                                    {formatDate(
                                                        passkey.lastUsedAt,
                                                        "Never used",
                                                    )}
                                                </TableCell>
                                                <TableCell>
                                                    <div className="flex justify-end gap-1">
                                                        <Button
                                                            size="icon-sm"
                                                            variant="helper"
                                                            aria-label={`Rename ${passkey.name}`}
                                                            onClick={() => {
                                                                setNewName(
                                                                    passkey.name,
                                                                );
                                                                setToRename(
                                                                    passkey,
                                                                );
                                                            }}>
                                                            <PencilIcon />
                                                        </Button>
                                                        <Button
                                                            size="icon-sm"
                                                            variant="helper"
                                                            aria-label={`Remove ${passkey.name}`}
                                                            onClick={() =>
                                                                setToDelete(
                                                                    passkey,
                                                                )
                                                            }>
                                                            <Trash2Icon />
                                                        </Button>
                                                    </div>
                                                </TableCell>
                                            </TableRow>
                                        ))}
                                    </TableBody>
                                </Table>
                            </TableContainer>
                        )}
                    </CardContent>
                </Card>
            </Page.Content>

            <Dialog
                open={!!toRename}
                onOpenChange={(open) => !open && setToRename(null)}>
                <DialogContent className="max-w-md">
                    <DialogHeader>
                        <DialogTitle>Rename passkey</DialogTitle>
                    </DialogHeader>
                    <form
                        className="flex flex-col gap-6"
                        onSubmit={(e) => {
                            e.preventDefault();
                            if (!toRename || !trimmedName) return;
                            rename.mutate({
                                passkeyId: toRename.id,
                                name: trimmedName,
                            });
                        }}>
                        <FormControl.Root>
                            <FormControl.Label htmlFor="passkey-name">
                                Name
                            </FormControl.Label>
                            <FormControl.Input>
                                <Input
                                    id="passkey-name"
                                    value={newName}
                                    maxLength={NAME_MAX_LENGTH}
                                    onChange={(e) => setNewName(e.target.value)}
                                    autoFocus
                                />
                            </FormControl.Input>
                        </FormControl.Root>
                        <DialogFooter>
                            <Button
                                size="md"
                                type="button"
                                variant="cancel"
                                onClick={() => setToRename(null)}>
                                Cancel
                            </Button>
                            <Button
                                size="md"
                                type="submit"
                                variant="primary"
                                disabled={!trimmedName}
                                loading={rename.isPending}>
                                Save
                            </Button>
                        </DialogFooter>
                    </form>
                </DialogContent>
            </Dialog>

            <ConfirmModal
                open={!!toDelete}
                title="Remove passkey"
                description={`"${toDelete?.name ?? ""}" will no longer sign you in. Also delete it from the device or password manager that holds it, or it will keep being offered on the sign-in page.`}
                confirmText="Remove passkey"
                variant="primary-dark"
                loading={remove.isPending}
                onConfirm={() => toDelete && remove.mutate(toDelete.id)}
                onCancel={() => setToDelete(null)}
            />
        </Page.Root>
    );
}
