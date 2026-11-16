package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/selfupdate"
)

// releaseCache 는 GitHub 쿼터를 보호하는 계층이다: 인증되지 않은 API 는 IP 당 시간당 60회뿐인데,
// 상단 바의 "새 버전 있음" 표시는 전체 페이지를 로드할 때마다 한 번씩 조회한다. 캐시가 한 번 무효화되면 사용자가 탭을 몇 개만 더
// 열어도 쿼터가 바닥나, 이후 정작 업데이트하려 해도 조회가 안 된다.

func newTestCache(fetch func(context.Context, *http.Client) (*selfupdate.Release, error)) *releaseCache {
	return &releaseCache{fetch: fetch}
}

func TestReleaseCacheServesFromCache(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	for range 5 {
		rel, err := c.get(t.Context(), nil, false)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if rel.TagName != "v0.3.8" {
			t.Fatalf("TagName = %q", rel.TagName)
		}
	}
	if calls != 1 {
		t.Errorf("5회 조회에서 원본 요청은 1회만 발생해야 함, 실제 %d회", calls)
	}
}

func TestReleaseCacheForceBypasses(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 사용자가 「업데이트 확인」을 누르면 실시간 결과를 받아야 하며, 아니면 방금 배포된 버전을 캐시가 만료될 때까지 볼 수 없다.
	if _, err := c.get(t.Context(), nil, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("force 는 캐시를 우회해야 함, 원본 요청 2회 기대, 실제 %d회", calls)
	}
}

func TestReleaseCacheExpiresAfterTTL(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v0.3.8"}, nil
	})

	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	// 저장 시각을 막 만료된 시점으로 당겨 TTL 도달을 시뮬레이션한다.
	c.at = time.Now().Add(-releaseTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("TTL 만료 후에는 다시 원본 요청해야 함, 2회 기대, 실제 %d회", calls)
	}
}

func TestReleaseCacheUsesShorterTTLForErrors(t *testing.T) {
	calls := 0
	c := newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return nil, errors.New("github 에 접근할 수 없음")
	})

	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("오류 반환을 기대함")
	}
	// 실패 결과도 잠시 캐시해야 하며, 아니면 GitHub 에 접근할 수 없을 때 페이지 로드마다 타임아웃을 한 번씩 헛되이 기다린다.
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("오류 반환을 기대함")
	}
	if calls != 1 {
		t.Errorf("오류는 짧게 캐시해야 함, 원본 요청 1회 기대, 실제 %d회", calls)
	}

	// 단 오류 TTL 은 성공 TTL 보다 확실히 짧아야 하며, 네트워크 복구 후 빠르게 자동 회복할 수 있어야 한다.
	if releaseErrTTL >= releaseTTL {
		t.Fatalf("오류 TTL(%v) 은 성공 TTL(%v) 보다 짧아야 함", releaseErrTTL, releaseTTL)
	}
	c.at = time.Now().Add(-releaseErrTTL - time.Second)
	if _, err := c.get(t.Context(), nil, false); err == nil {
		t.Fatal("오류 반환을 기대함")
	}
	if calls != 2 {
		t.Errorf("오류 TTL 만료 후에는 재시도해야 함, 2회 기대, 실제 %d회", calls)
	}
}

func TestReleaseCacheDoesNotPoisonOnCallerCancel(t *testing.T) {
	good := &selfupdate.Release{TagName: "v0.3.8"}
	c := newTestCache(func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return good, nil
	})
	if _, err := c.get(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}

	// 방문자가 탭을 닫으면 요청이 취소된다. 그것이 GitHub 에 문제가 있다는 뜻은 아니므로, "취소됨"을
	// 캐시에 절대 기록하면 안 된다——아니면 이후 30분 동안 모든 방문자가 영문 모를 오류를 받게 된다.
	c.fetch = func(ctx context.Context, _ *http.Client) (*selfupdate.Release, error) {
		return nil, ctx.Err()
	}
	c.at = time.Now().Add(-releaseTTL - time.Second) // 캐시를 만료시켜 원본 요청을 강제한다

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.get(ctx, nil, false); err == nil {
		t.Fatal("호출자가 취소한 경우 오류를 그대로 전달해야 함")
	}

	// 핵심 불변식: 취소된 그 호출은 어떤 흔적도 남기지 않는다——캐시에 "취소됨" 오류도 없고,
	// 직전의 정상 결과도 그대로 유지된다.
	if c.err != nil {
		t.Fatalf("취소 오류는 캐시에 기록되면 안 됨, 받은 값 %v", c.err)
	}
	if c.rel == nil || c.rel.TagName != "v0.3.8" {
		t.Fatalf("캐시는 직전의 정상 결과를 유지해야 함, 받은 값 %+v", c.rel)
	}

	// 그 취소는 어떤 새 데이터도 가져오지 못했으므로, 다음 방문자는 다시 원본 요청해야 하며——정상적으로 결과를 받을 수 있고,
	// 직전 취소의 영향을 받지 않는다.
	c.fetch = func(context.Context, *http.Client) (*selfupdate.Release, error) {
		return good, nil
	}
	rel, err := c.get(t.Context(), nil, false)
	if err != nil {
		t.Fatalf("취소 이후의 정상 요청은 오류가 나면 안 됨: %v", err)
	}
	if rel == nil || rel.TagName != "v0.3.8" {
		t.Fatalf("정상 결과를 받아야 함, 받은 값 %+v", rel)
	}
}
