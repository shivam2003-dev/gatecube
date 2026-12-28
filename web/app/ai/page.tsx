"use client";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect } from "react";
import { call, type ReviewDetail } from "@/lib/api";

/** AI scans live on the repository page. Old links still arrive there. */
function Go() {
  const router = useRouter(), id = Number(useSearchParams().get("id"));
  useEffect(() => {
    if (!id) return router.replace("/repositories/");
    call<ReviewDetail>(`/ai/reviews/${id}`).then((v) => router.replace(`/repo/?id=${v.repo_id}&tab=AI+scan&review=${id}`), () => router.replace("/repositories/"));
  }, [id, router]);
  return null;
}
export default function Page() { return <Suspense><Go /></Suspense>; }
