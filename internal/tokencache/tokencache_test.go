package tokencache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestCacheRenewsBeforeExpiry(t *testing.T) {
	clk := &clock{t: time.Unix(1_000_000, 0)}
	c := New[string](4, 5*time.Minute, clk.now)
	var mints atomic.Int32
	mint := func(context.Context) (string, time.Time, error) {
		n := mints.Add(1)
		return fmt.Sprint("token-", n), clk.now().Add(time.Hour), nil
	}
	ctx := context.Background()
	a, _ := c.Get(ctx, "k", mint)
	b, _ := c.Get(ctx, "k", mint)
	if a != b || mints.Load() != 1 {
		t.Fatalf("not cached: %q %q %d", a, b, mints.Load())
	}
	clk.add(56 * time.Minute)
	d, _ := c.Get(ctx, "k", mint)
	if d == a {
		t.Fatal("served a token inside the renewal margin")
	}
}

func TestCacheBounded(t *testing.T) {
	clk := &clock{t: time.Unix(1_000_000, 0)}
	c := New[int](2, time.Minute, clk.now)
	for i := range 10 {
		_, err := c.Get(context.Background(), fmt.Sprint(i),
			func(context.Context) (int, time.Time, error) {
				return i, clk.now().Add(time.Hour), nil
			})
		if err != nil {
			t.Fatal(err)
		}
	}
	if c.Len() > 2 {
		t.Fatalf("cache holds %d entries, max 2", c.Len())
	}
}

func TestCacheDoesNotStoreErrors(t *testing.T) {
	c := New[int](2, time.Minute, time.Now)
	boom := errors.New("boom")
	_, err := c.Get(context.Background(), "k", func(context.Context) (int, time.Time, error) {
		return 0, time.Time{}, boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if c.Len() != 0 {
		t.Fatal("error cached")
	}
	_, err = c.Get(context.Background(), "k", func(context.Context) (int, time.Time, error) {
		return 1, time.Time{}, nil
	})
	if err == nil {
		t.Fatal("value without expiry accepted")
	}
}

func TestCacheSharesInflight(t *testing.T) {
	c := New[int](2, time.Minute, time.Now)
	release := make(chan struct{})
	var mints atomic.Int32
	mint := func(context.Context) (int, time.Time, error) {
		mints.Add(1)
		<-release
		return 7, time.Now().Add(time.Hour), nil
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if v, err := c.Get(context.Background(), "k", mint); err != nil || v != 7 {
				t.Errorf("Get = %d, %v", v, err)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if mints.Load() != 1 {
		t.Fatalf("minted %d times", mints.Load())
	}
}
