package server

import (
	"context"
	"testing"
)

func TestCreateGoalsNilTask(t *testing.T) {
	if got := (&Server{}).createGoals(context.Background(), nil, 0, nil); len(got) != 0 {
		t.Fatalf("nil task produced goals: %+v", got)
	}
}
