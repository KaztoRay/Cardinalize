"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";

import { CodeReviewPanel } from "./_components/code-review";

export default function CodeReviewPage() {
  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="min-w-0 flex-1 space-y-2">
        <Badge variant="outline">Offensive · Source Review</Badge>
        <h1 className="font-semibold text-2xl tracking-tight">소스 코드 취약점 점검</h1>
        <p className="max-w-3xl text-muted-foreground text-sm leading-relaxed">
          오픈소스 저장소를 클론하거나 로컬 경로(디컴파일된 APK·펌웨어 소스)를 지정하면, 탐지 모델이 취약점을
          제안하고 검증 모델이 코드 근거로 확정/반증합니다. 권장 구성은 탐지 Codex(OpenAI) · 검증 Claude입니다.
        </p>
      </div>
      <CodeReviewPanel />
    </div>
  );
}
