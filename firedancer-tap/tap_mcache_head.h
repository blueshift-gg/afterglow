#ifndef HEADER_afterglow_fd_tap_mcache_head_h
#define HEADER_afterglow_fd_tap_mcache_head_h

#include "../../tango/mcache/fd_mcache.h"

/* Next sequence number to be published on `mcache` (1 past the newest
   completed publish currently in the ring, or `seq0` when nothing has
   been published yet).

   `fd_stem` never updates `mcache`'s `seq[0]` sync field, so
   `fd_mcache_seq_query` stays at `seq0` for the validator's entire run.
   Scanning the `depth` metadata lines finds the live tip directly so a
   tap attaching mid-run skips cached history instead of replaying up to
   `depth` old fragments (or starting one slot ahead of the producer's
   wrap point).

   In `fd_mcache_new`, an untouched line `i` holds `seq0 + i - 1`, and
   during `fd_mcache_publish` of `S` into line `i`, `mline->seq` is set
   to `S - 1` before metadata is written.  Neither maps back to line `i`
   under `fd_mcache_line_idx( s, depth ) == i`; only completed publishes
   into line `i` do. */

static inline ulong
tap_mcache_head_seq( fd_frag_meta_t const * mcache,
                     ulong                  depth ) {
  ulong next = fd_mcache_seq0( mcache );
  for( ulong i = 0UL; i < depth; i++ ) {
    ulong s = __atomic_load_n( &mcache[ i ].seq, __ATOMIC_ACQUIRE );
    if( fd_mcache_line_idx( s, depth ) == i ) {
      ulong cand = fd_seq_inc( s, 1UL );
      if( fd_seq_gt( cand, next ) ) next = cand;
    }
  }
  return next;
}

#endif /* HEADER_afterglow_fd_tap_mcache_head_h */
