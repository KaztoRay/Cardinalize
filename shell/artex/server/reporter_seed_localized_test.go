package server

import "testing"

// TestReporterSeedLabelsLocalized 는 시드되는 reporter 에이전트의 표시 전용 라벨
// (reporterAgentName·reporterAgentDescription)이 한국어로 유지되는지 지키는 회귀 방어
// 테스트다. 이 두 문자열은 `agentDTO`(server_mgmt.go)로 system/agents UI 에만 렌더되고,
// 어떤 에이전트 system 프롬프트에도(renderSystem 은 key→섹션[A] agent.ReporterDefaultPrompt
// 로만 조립) 모델 기반 에이전트 선택에도(reporter 트리거는 report_finding 도구 호출 기반
// OnToolCall·결정적) 들어가지 않는 순수 UI 라벨이다. reporter 의 두뇌 본문
// (agent.ReporterDefaultPrompt)은 모델 입력이라 이 테스트 대상이 아니며, 트리거 주입
// 메시지(reporterToolCallMessage)는 전면 한국어화 방침에 따라 한국어로 번역되었다(과거에는
// 두뇌 입력 보존 원칙으로 중국어 원문을 유지했음). 한국어 판정은 assertKoreanError(한글 포함·중국어 한자 0,
// intercept_archive_localized_test.go)를 재사용한다. [[F35]] [[G133]]
func TestReporterSeedLabelsLocalized(t *testing.T) {
	assertKoreanError(t, "reporter_name", reporterAgentName)
	assertKoreanError(t, "reporter_description", reporterAgentDescription)
}
