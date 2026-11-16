// Mock 스위치. 빌드 시 주입되는 공개 변수(NEXT_PUBLIC_ 접두사만 브라우저에서 읽기 가능）。
// Vercel 에 설정 NEXT_PUBLIC_MOCK=1 즉 전체 사이트가 mock 사용, 백엔드 불필요。
export const MOCK = process.env.NEXT_PUBLIC_MOCK === "1";
