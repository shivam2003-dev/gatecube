"use client";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { Findings } from "@/lib/findings";

function Inner() {
  const params = useSearchParams();
  return <Findings key={params.toString()} initial={new URLSearchParams(params)} />;
}
export default function Page() {
  return <><h1>Findings</h1><Suspense><Inner /></Suspense></>;
}
