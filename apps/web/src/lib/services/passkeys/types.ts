export type Passkey = {
    id: string;
    name: string;
    /** "multiDevice": synced (e.g. iCloud Keychain, Google Password Manager). */
    deviceType: "singleDevice" | "multiDevice" | string;
    backedUp: boolean;
    createdAt: string;
    lastUsedAt: string | null;
};
