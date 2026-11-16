import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

// 드로어/다이얼로그(Sheet/Dialog)의 onInteractOutside 닫힘 판정 보조.
//
// 배경: 드로어 내 Radix 팝업(Select 드롭다운, DropdownMenu, Popover 등)이 드로어로 portal됨
// 이외. 팝업이 열린 상태에서 마스크/드로어 밖을 눌러 닫으려 할 때, 이 pointerdown 은 Select 와 Sheet 둘 다에
// DismissableLayer 동시 처리;Select 먼저 닫히고 discrete 이벤트이면 React 가 동기 flush 하므로
// Sheet의 핸들러 차례가 되면 팝업 레이어의 data-state는 이미 다음으로 바뀜 closed —— 위치"현재"팝업 레이어가 열렸는지 감지
// 본질적으로 신뢰할 수 없음(실측 검증됨).
//
// 올바른 방법: Radix의 pointerdown 리스너는 버블링 단계에 있음;우리는 capture 단계(그보다 먼저)에서 우선
// "지금 팝업 레이어가 열려 있는지"기록해 두고, onInteractOutside 가 이 기록값을 읽어 닫기 허용 여부를 결정.
function isRadixOverlayOpenNow(): boolean {
  if (typeof document === "undefined") return false;
  return !!document.querySelector(
    [
      "[data-slot='select-trigger'][data-state='open']",
      "[data-slot='select-content'][data-state='open']",
      "[role='listbox'][data-state='open']",
      "[data-radix-popper-content-wrapper]",
      "[aria-expanded='true'][data-state='open']",
    ].join(","),
  );
}

let overlayOpenAtLastPointerDown = false;
if (typeof document !== "undefined") {
  document.addEventListener(
    "pointerdown",
    () => {
      overlayOpenAtLastPointerDown = isRadixOverlayOpenNow();
    },
    true, // capture:Radix의 버블링 단계 pointerdown 핸들러보다 먼저 기록
  );
}

// radixOverlayWasOpenAtPointerDown 반환"가장 최근 pointerdown 발생 시 Radix 팝업 레이어가 있었는지
// 켜짐". 드로어/다이얼로그는 이에 따라: 팝업 레이어가 열려 있을 때 오버레이 클릭 → 팝업만 닫고 자신은 닫지 않음.
export function radixOverlayWasOpenAtPointerDown(): boolean {
  return overlayOpenAtLastPointerDown;
}

// copyText 텍스트를 클립보드에 기록하고 성공 여부를 반환.
// 배경: navigator.clipboard 는 보안 컨텍스트(HTTPS / localhost)에서만 사용 가능;통과 IP + HTTP
// 접근 시 undefined, 이 경우 다음으로 폴백 execCommand("copy").
export async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 계속 다운그레이드 방안으로 진행
    }
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.left = "-9999px";
    textarea.style.top = "0";
    document.body.appendChild(textarea);
    textarea.focus();
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export const getInitials = (str: string): string => {
  if (typeof str !== "string" || !str.trim()) return "?";

  return (
    str
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((word) => word[0])
      .join("")
      .toUpperCase() || "?"
  );
};

export function formatCurrency(
  amount: number,
  opts?: {
    currency?: string;
    locale?: string;
    minimumFractionDigits?: number;
    maximumFractionDigits?: number;
    noDecimals?: boolean;
  },
) {
  const { currency = "USD", locale = "en-US", minimumFractionDigits, maximumFractionDigits, noDecimals } = opts ?? {};

  const formatOptions: Intl.NumberFormatOptions = {
    style: "currency",
    currency,
    minimumFractionDigits: noDecimals ? 0 : minimumFractionDigits,
    maximumFractionDigits: noDecimals ? 0 : maximumFractionDigits,
  };

  return new Intl.NumberFormat(locale, formatOptions).format(amount);
}
