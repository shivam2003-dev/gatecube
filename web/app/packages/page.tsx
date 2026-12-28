"use client";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { Packages } from "@/lib/packages";

function Inner() { return <Packages initial={useSearchParams().get("q") ?? ""} />; }
export default function Page() {
  return <><div><h1>Packages</h1><p className="muted">Everything your repositories depend on, and the packages inside their container images.</p></div><Suspense><Inner /></Suspense></>;
}
