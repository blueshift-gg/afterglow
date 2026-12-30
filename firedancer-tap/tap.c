/* afterglow-fd-tap: streams a running Firedancer validator's replayed and
   rooted blocks to the Afterglow sidecar.

     afterglow-fd-tap --config <the validator's config.toml> [--log-path <file>] tap

   It rebuilds the validator's topology from its config (as `firedancer
   monitor` does), refuses to attach unless the running validator is this
   exact commit and topology layout, maps the `replay_out` workspace
   READ-ONLY, and polls the replay tile's `replay_out` link as an
   unregistered consumer: the link has no fseq for it, so the replay tile
   never waits on the tap, and the tap never writes to Firedancer memory
   (the pages are mapped PROT_READ).

   It writes length-prefixed records to stdout (format version 1; the
   reader is sidecar/src/source/tap.rs, which documents the format):
   hello first, then slot_completed and root_advanced as replay publishes
   them, and gap when it was overrun (the records in between are lost; the
   sidecar starts over).  Logs go to stderr.  It exits non-zero if it
   cannot attach, if the layout is wrong, or if stdout closes.

   It never uses the validator's `[log] path`: Firedancer's fd_main would
   open that path (appending to the validator's log file; for "-" writing
   the permanent log to stdout, which here is the record stream; for ""
   creating a new /tmp file on every start).  The tap boots its log with
   its own path instead: --log-path, or /dev/null by default, so it logs
   to stderr only.

   Built inside a Firedancer checkout by build.sh, which compiles this
   file in place of the `firedancer` binary's main: it includes that main
   for the validator's tiles, objects and topology, and replaces its
   commands with `tap`. */

#define main    afterglow_unused_firedancer_main
#define ACTIONS afterglow_unused_firedancer_actions
#include "../firedancer/main.c"
#undef  main
#undef  ACTIONS

#include "../shared/fd_bootinfo.h"
#include "../../discof/replay/fd_replay_tile.h"
#include "../../discof/genesis/genesis_hash.h"
#include "../../util/fd_version.h"
#include "../../util/sandbox/fd_sandbox.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define TAP_FORMAT_VERSION ((ushort)1)

#define REC_HELLO          ((uchar)1)
#define REC_SLOT_COMPLETED ((uchar)2)
#define REC_ROOT_ADVANCED  ((uchar)3)
#define REC_GAP            ((uchar)4)

static void
out_bytes( void const * p,
           ulong        sz ) {
  if( FD_UNLIKELY( fwrite( p, 1UL, sz, stdout )!=sz ) )
    FD_LOG_ERR(( "writing to stdout failed (%i-%s): the sidecar went away", errno, fd_io_strerror( errno ) ));
}

static void out_u8 ( uchar  v ) { out_bytes( &v, 1UL ); }
static void out_u16( ushort v ) { out_bytes( &v, 2UL ); } /* little endian hosts only (FD is) */
static void out_u32( uint   v ) { out_bytes( &v, 4UL ); }
static void out_u64( ulong  v ) { out_bytes( &v, 8UL ); }
static void out_hash( fd_hash_t const * h ) { out_bytes( h->uc, 32UL ); }

/* Every record is flushed as soon as it is written: the sidecar acts on
   it, and nothing waits in a buffer if the tap dies. */
static void
out_end( void ) {
  if( FD_UNLIKELY( fflush( stdout ) ) )
    FD_LOG_ERR(( "writing to stdout failed (%i-%s): the sidecar went away", errno, fd_io_strerror( errno ) ));
}

static void
emit_hello( int                has_genesis,
            uchar const *      genesis,
            char const *       version ) {
  ushort n = (ushort)strlen( version );
  out_u32( (uint)(1UL + 2UL + 1UL + 32UL + 2UL + n) );
  out_u8 ( REC_HELLO );
  out_u16( TAP_FORMAT_VERSION );
  out_u8 ( (uchar)!!has_genesis );
  out_bytes( genesis, 32UL );
  out_u16( n );
  out_bytes( version, n );
  out_end();
}

static void
emit_slot_completed( fd_replay_slot_completed_t const * m ) {
  out_u32( 1U + 8U + 8U + 32U*3U );
  out_u8 ( REC_SLOT_COMPLETED );
  out_u64( m->slot );
  out_u64( m->parent_slot );
  out_hash( &m->block_id );
  out_hash( &m->parent_block_id );
  out_hash( &m->bank_hash );
  out_end();
}

static void
emit_root_advanced( fd_replay_root_advanced_t const * m ) {
  out_u32( 1U + 8U + 32U*2U );
  out_u8 ( REC_ROOT_ADVANCED );
  out_u64( m->slot );
  out_hash( &m->block_id );
  out_hash( &m->bank_hash );
  out_end();
}

static void
emit_gap( ulong expected,
          ulong found ) {
  out_u32( 1U + 8U + 8U );
  out_u8 ( REC_GAP );
  out_u64( expected );
  out_u64( found );
  out_end();
}

/* Requires a live validator of this exact build and topology layout.
   fd_bootinfo_check_layout passes when it finds no descriptor (an older
   validator); the tap does not. */

static fd_bootinfo_t info;

static void
require_same_build( config_t const * config ) {
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, PATH_MAX, NULL, "%s/%s.bootinfo", config->hugetlbfs.mount_path, config->name ) );
  if( FD_UNLIKELY( -1==fd_bootinfo_path_read( path, &info ) ) )
    FD_LOG_ERR(( "no readable validator descriptor at %s: is the validator running with this config?", path ));
  if( FD_UNLIKELY( !fd_bootinfo_live( &info ) ) )
    FD_LOG_ERR(( "the validator described by %s is not running", path ));
  if( FD_UNLIKELY( strcmp( info.commit_ref, fd_commit_ref_cstr ) ) )
    FD_LOG_ERR(( "the validator runs commit %s, this tap was built at %s: rebuild the tap at the validator's commit",
                 info.commit_ref, fd_commit_ref_cstr ));
  if( FD_UNLIKELY( info.topo_layout_hash!=config->topo.layout_hash ) )
    FD_LOG_ERR(( "the validator's topology layout differs from this config's: pass the validator's own config" ));
  fd_bootinfo_check_layout( config );
}

static volatile sig_atomic_t stop;
static void on_signal( int sig ) { (void)sig; stop = 1; }

static void
tap_cmd_fn( args_t *   args,
            config_t * config ) {
  (void)args;
  signal( SIGPIPE, SIG_IGN ); /* a closed stdout fails the write instead */
  signal( SIGTERM, on_signal );
  signal( SIGINT,  on_signal );

  require_same_build( config );

  fd_topo_t * topo = &config->topo;
  ulong link_id = fd_topo_find_link( topo, "replay_out", 0UL );
  if( FD_UNLIKELY( link_id==ULONG_MAX ) ) FD_LOG_ERR(( "this topology has no replay_out link" ));
  fd_topo_link_t * link = &topo->links[ link_id ];
  ulong wksp_id = fd_topo_find_wksp( topo, "replay_out" );
  if( FD_UNLIKELY( wksp_id==ULONG_MAX ) ) FD_LOG_ERR(( "this topology has no replay_out workspace" ));
  fd_topo_wksp_t * wksp = &topo->workspaces[ wksp_id ];
  if( FD_UNLIKELY( topo->objs[ link->mcache_obj_id ].wksp_id!=wksp_id ||
                   topo->objs[ link->dcache_obj_id ].wksp_id!=wksp_id ) )
    FD_LOG_ERR(( "replay_out's mcache or dcache is not in the replay_out workspace" ));

  /* PROT_READ mapping: a stray write would fault, not corrupt. */
  fd_topo_join_workspace( topo, wksp, FD_SHMEM_JOIN_MODE_READ_ONLY, FD_TOPO_CORE_DUMP_LEVEL_DISABLED );
  fd_topo_workspace_fill( topo, wksp );

  /* Nothing below needs root. */
  if( FD_LIKELY( !getuid() ) ) fd_sandbox_switch_uid_gid( config->uid, config->gid );

  fd_frag_meta_t const * mcache = link->mcache;
  if( FD_UNLIKELY( !mcache ) ) FD_LOG_ERR(( "replay_out mcache did not join" ));
  ulong depth = fd_mcache_depth( mcache );
  void const * base = fd_topo_obj_wksp_base( topo, link->dcache_obj_id );
  uchar const * data    = (uchar const *)link->dcache;
  if( FD_UNLIKELY( !data ) ) FD_LOG_ERR(( "replay_out dcache did not join" ));
  ulong         data_sz = fd_dcache_data_sz( data );

  uchar genesis[ 32 ] = {0};
  errno = 0;
  int has_genesis = 0==read_genesis_bin( config->paths.genesis, NULL, genesis );
  int genesis_err = errno; /* before anything else can change it */
  if( FD_UNLIKELY( !has_genesis ) )
    FD_LOG_WARNING(( "cannot read genesis %s (%i-%s): hello carries no genesis hash, so the sidecar will not sign",
                     config->paths.genesis, genesis_err, fd_io_strerror( genesis_err ) ));

  char version[ 128 ];
  FD_TEST( fd_cstr_printf_check( version, sizeof(version), NULL, "%s (%s)", fd_version_cstr, fd_commit_ref_cstr ) );
  emit_hello( has_genesis, genesis, version );
  FD_LOG_NOTICE(( "attached to %s replay_out (depth %lu), read-only", config->name, depth ));

  ulong seq    = fd_mcache_seq_query( fd_mcache_seq_laddr_const( mcache ) );
  int   synced = 0; /* until the first frag is read, falling behind is not a gap */
  ulong frags = 0UL, emitted = 0UL, gaps = 0UL, idle = 0UL;
  static uchar buf[ sizeof(fd_replay_message_t) ];

  /* Reading a frag is a seqlock read: an acquire load of the line's seq,
     the metadata and payload, an acquire fence, and the seq again.  If the
     seq moved, the producer overwrote the line (or its payload) while we
     read, and what we copied is discarded.  The acquire load and fence
     order the reads on weakly ordered CPUs (ARM) as well as on x86. */
  while( !stop ) {
    fd_frag_meta_t const * mline = mcache + fd_mcache_line_idx( seq, depth );
    ulong seq_found = __atomic_load_n( &mline->seq, __ATOMIC_ACQUIRE );
    long  diff      = fd_seq_diff( seq_found, seq );
    if( diff<0L ) {
      /* Caught up.  A stopped validator publishes nothing more: exit so
         the sidecar sees the tap end rather than a silent stream. */
      if( FD_UNLIKELY( ++idle%5000UL==0UL && !fd_bootinfo_live( &info ) ) )
        FD_LOG_ERR(( "the validator stopped" ));
      struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000L };
      nanosleep( &ts, NULL );
      continue;
    }
    if( diff>0L ) {
      /* Overrun: the producer lapped us. */
      if( synced ) {
        gaps++;
        emit_gap( seq, seq_found );
        FD_LOG_WARNING(( "overrun at seq %lu (found %lu)", seq, seq_found ));
      }
      seq = seq_found;
      continue;
    }
    ulong sig   = __atomic_load_n( &mline->sig,   __ATOMIC_RELAXED );
    ulong chunk = __atomic_load_n( &mline->chunk, __ATOMIC_RELAXED );
    ulong sz    = __atomic_load_n( &mline->sz,    __ATOMIC_RELAXED );
    int want = sig==REPLAY_SIG_SLOT_COMPLETED || sig==REPLAY_SIG_ROOT_ADVANCED;
    int bad  = 0;
    if( want ) {
      /* chunk and sz may be torn: never copy from outside the dcache's
         data region, or more than a message. */
      uchar const * src = (uchar const *)fd_chunk_to_laddr_const( base, chunk );
      bad = sz>sizeof(buf) || src<data || src>data+data_sz || sz>(ulong)(data+data_sz-src);
      if( FD_LIKELY( !bad ) ) fd_memcpy( buf, src, sz );
    }
    __atomic_thread_fence( __ATOMIC_ACQUIRE );
    ulong seq_test = __atomic_load_n( &mline->seq, __ATOMIC_RELAXED );
    if( FD_UNLIKELY( seq_test!=seq || bad ) ) {
      /* Overwritten while reading, or a frag outside the data region:
         either way what was copied cannot be trusted. */
      if( synced ) {
        gaps++;
        emit_gap( seq, seq_test );
        FD_LOG_WARNING(( "%s at seq %lu (chunk %lu, sz %lu)", bad ? "frag outside the dcache" : "overrun while reading",
                         seq, chunk, sz ));
      }
      seq = fd_mcache_seq_query( fd_mcache_seq_laddr_const( mcache ) );
      continue;
    }
    synced = 1;
    frags++;
    if( sig==REPLAY_SIG_SLOT_COMPLETED ) {
      if( FD_UNLIKELY( sz<sizeof(fd_replay_slot_completed_t) ) )
        FD_LOG_ERR(( "slot_completed frag of %lu bytes, expected %lu", sz, sizeof(fd_replay_slot_completed_t) ));
      emit_slot_completed( (fd_replay_slot_completed_t const *)buf );
      emitted++;
    } else if( sig==REPLAY_SIG_ROOT_ADVANCED ) {
      if( FD_UNLIKELY( sz<sizeof(fd_replay_root_advanced_t) ) )
        FD_LOG_ERR(( "root_advanced frag of %lu bytes, expected %lu", sz, sizeof(fd_replay_root_advanced_t) ));
      emit_root_advanced( (fd_replay_root_advanced_t const *)buf );
      emitted++;
    }
    seq = fd_seq_inc( seq, 1UL );
  }
  fflush( stdout );
  FD_LOG_NOTICE(( "stopping: %lu frags read, %lu records, %lu gaps", frags, emitted, gaps ));
}

static action_t tap_action = {
  .name           = "tap",
  .description    = "Stream replay_out's slot_completed and root_advanced to stdout for the Afterglow sidecar",
  .usage          = "tap [--log-path <file>]",
  .require_config = 1,
  .fn             = tap_cmd_fn,
};

action_t * ACTIONS[] = {
  &tap_action,
  &fd_action_help,
  &fd_action_version,
  NULL,
};

#include "../shared/boot/fd_boot.h"

static config_t tap_config;

/* Not fd_main: that boots the log with the validator's [log] path (see
   the comment at the top).  This does what fd_main does for one action,
   with the tap's own log path. */
int
main( int     argc,
      char ** argv ) {
  fd_config_file_t _default = fd_config_file_default();
  fd_config_file_t testnet  = fd_config_file_testnet();
  fd_config_file_t devnet   = fd_config_file_devnet();
  fd_config_file_t mainnet  = fd_config_file_mainnet();
  fd_config_file_t * configs[] = { &_default, &testnet, &devnet, &mainnet, NULL };

  fd_version_private_boot( &argc, &argv );
  argc--; argv++;
  char const * config_path = fd_env_strip_cmdline_cstr( &argc, &argv, "--config",   NULL, NULL );
  char const * log_path    = fd_env_strip_cmdline_cstr( &argc, &argv, "--log-path", NULL, "/dev/null" );
  if( argc==1 && !strcmp( argv[ 0 ], "version" ) ) { fd_action_version.fn( NULL, NULL ); return 0; }
  if( !config_path ) { fprintf( stderr, "usage: afterglow-fd-tap --config <config.toml> [--log-path <file>] tap\n" ); return 1; }
  /* "" would become a new /tmp file, "-" the record stream (stdout). */
  if( !log_path[ 0 ] || !strcmp( log_path, "-" ) ) {
    fprintf( stderr, "--log-path must name a file (default /dev/null: log to stderr only)\n" );
    return 1;
  }

  fd_main_init( &argc, &argv, &tap_config, config_path, 0, 0, log_path, configs, 0 );
  fd_cstr_ncpy( tap_config.action, tap_action.name, sizeof( tap_config.action ) );
  fd_topo_initialize( &tap_config );

  if( argc!=1 || strcmp( argv[ 0 ], "tap" ) ) FD_LOG_ERR(( "usage: afterglow-fd-tap --config <config.toml> [--log-path <file>] tap" ));
  tap_cmd_fn( NULL, &tap_config );
  return 0;
}
