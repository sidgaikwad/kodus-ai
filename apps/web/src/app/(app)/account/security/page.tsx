import type { Metadata } from "next";

import { SecurityPage } from "./_page-component";

export const metadata: Metadata = {
    title: "Security",
    openGraph: { title: "Security" },
};

export default function Page() {
    return <SecurityPage />;
}
