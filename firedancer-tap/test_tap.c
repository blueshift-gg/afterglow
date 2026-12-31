/* Unit test for tap_mcache_head_seq and tap's attach-at-tip poll behavior. */

#include "tap_mcache_head.h"

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal log stubs so test_tap links with fd_mcache.c alone, without a full
   fd_util build. */
char const *
fd_log_private_0( char const * fmt, ... ) {
  static char buf[ 1024 ];
  va_list ap;
  va_start( ap, fmt );
  vsnprintf( buf, sizeof(buf), fmt, ap );
  va_end( ap );
  return buf;
}

void
fd_log_private_1( int          level,
                  long         now,
                  char const * file,
                  int          line,
                  char const * func,
                  char const * msg ) {
  (void)level; (void)now;
  fprintf( stderr, "%s(%i)[%s]: %s\n", file, line, func, msg );
}

void
fd_log_private_2( int          level,
                  long         now,
                  char const * file,
                  int          line,
                  char const * func,
                  char const * msg ) {
  fd_log_private_1( level, now, file, line, func, msg );
  abort();
}

long fd_log_wallclock( void ) { return 0L; }

#define TEST_DEPTH (64UL)

static uchar __attribute__((aligned(FD_MCACHE_ALIGN)))
test_shmem[ FD_MCACHE_FOOTPRINT( TEST_DEPTH, 0UL ) ];

static fd_frag_meta_t *
make_mcache( ulong seq0 ) {
  void * sh = fd_mcache_new( test_shmem, TEST_DEPTH, 0UL, seq0 );
  assert( sh );
  fd_frag_meta_t * mc = fd_mcache_join( sh );
  assert( mc );
  return mc;
}

/* Simulate tap's poll step: returns 1 if `seq` is ready (and advances
   `*pseq`), 0 if caught up (`diff < 0`), or -1 on overrun (`diff > 0`). */
static int
poll_once( fd_frag_meta_t const * mcache,
           ulong                  depth,
           ulong *                pseq,
           ulong *                out_sig ) {
  ulong seq = *pseq;
  fd_frag_meta_t const * mline = mcache + fd_mcache_line_idx( seq, depth );
  ulong seq_found = __atomic_load_n( &mline->seq, __ATOMIC_ACQUIRE );
  long  diff      = fd_seq_diff( seq_found, seq );
  if( diff < 0L ) return 0;
  if( diff > 0L ) return -1;
  ulong sig = __atomic_load_n( &mline->sig, __ATOMIC_RELAXED );
  __atomic_thread_fence( __ATOMIC_ACQUIRE );
  if( __atomic_load_n( &mline->seq, __ATOMIC_RELAXED ) != seq ) return -1;
  *out_sig = sig;
  *pseq    = fd_seq_inc( seq, 1UL );
  return 1;
}

static void
test_seq0( ulong seq0 ) {
  /* 1. Fresh mcache: nothing published yet. Uninitialized lines hold
     seq0 + i - 1 (up to seq0 + depth - 2), which must NOT fool the scan. */
  fd_frag_meta_t * mc = make_mcache( seq0 );
  assert( tap_mcache_head_seq( mc, TEST_DEPTH ) == seq0 );
  ulong seq = tap_mcache_head_seq( mc, TEST_DEPTH );
  ulong sig = 0UL;
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 );

  /* 2. Partially filled ring (< depth publishes). Attaching now must
     skip 0..17 and only read >= 17. */
  for( ulong k = 0UL; k < 17UL; k++ ) {
    ulong s = fd_seq_inc( seq0, k );
    fd_mcache_publish( mc, TEST_DEPTH, s, 1000UL + k, 0U, 0U, 0U, 0U, 0U );
  }
  seq = tap_mcache_head_seq( mc, TEST_DEPTH );
  assert( seq == fd_seq_inc( seq0, 17UL ) );
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 ); /* no old events */

  fd_mcache_publish( mc, TEST_DEPTH, fd_seq_inc( seq0, 17UL ), 9999UL, 0U, 0U, 0U, 0U, 0U );
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 1 );
  assert( sig == 9999UL );
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 );

  /* 3. Long-running validator (many wraps, e.g. 1 day into a run),
     including the exact wrap boundary (depth - 1, depth, depth + 1). */
  ulong counts[] = { TEST_DEPTH - 1UL, TEST_DEPTH, TEST_DEPTH + 1UL, TEST_DEPTH * 500UL + 63UL };
  for( ulong c = 0UL; c < sizeof(counts)/sizeof(counts[0]); c++ ) {
    mc = make_mcache( seq0 );
    ulong total = counts[ c ];
    for( ulong k = 0UL; k < total; k++ ) {
      fd_mcache_publish( mc, TEST_DEPTH, fd_seq_inc( seq0, k ), k, 0U, 0U, 0U, 0U, 0U );
    }
    ulong expected_head = fd_seq_inc( seq0, total );
    seq = tap_mcache_head_seq( mc, TEST_DEPTH );
    assert( seq == expected_head );
    /* Caught up immediately: zero historical events read, zero startup gaps. */
    assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 );

    /* Only newly published events are consumed. */
    fd_mcache_publish( mc, TEST_DEPTH, expected_head, 0xABCDUL, 0U, 0U, 0U, 0U, 0U );
    assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 1 );
    assert( sig == 0xABCDUL );
    assert( seq == fd_seq_inc( expected_head, 1UL ) );
    assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 );
  }

  /* 4. Mid-publish state: producer is currently overwriting the next slot S
     and has set mline->seq = fd_seq_dec( S, 1UL ) (first step of
     fd_mcache_publish).  tap_mcache_head_seq must return S (wait for S to
     finish publishing), neither S + 1 nor an old wrapped sequence. */
  mc = make_mcache( seq0 );
  ulong published = TEST_DEPTH * 10UL + 7UL;
  for( ulong k = 0UL; k < published; k++ ) {
    fd_mcache_publish( mc, TEST_DEPTH, fd_seq_inc( seq0, k ), k, 0U, 0U, 0U, 0U, 0U );
  }
  ulong next_s = fd_seq_inc( seq0, published );
  fd_frag_meta_t * writing = mc + fd_mcache_line_idx( next_s, TEST_DEPTH );
  writing->seq = fd_seq_dec( next_s, 1UL ); /* mid-write marker */

  seq = tap_mcache_head_seq( mc, TEST_DEPTH );
  assert( seq == next_s );
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 0 ); /* waits until publish finishes */

  writing->sig = 0x55AAUL;
  __atomic_store_n( &writing->seq, next_s, __ATOMIC_RELEASE );
  assert( poll_once( mc, TEST_DEPTH, &seq, &sig ) == 1 );
  assert( sig == 0x55AAUL );
}

int
main( void ) {
  test_seq0( 0UL );
  test_seq0( 1234567890UL );
  /* Cyclic wrap across ULONG_MAX -> 0 */
  test_seq0( ULONG_MAX - 100UL );
  test_seq0( ULONG_MAX - (TEST_DEPTH / 2UL) );
  puts( "test_tap: ok" );
  return 0;
}
