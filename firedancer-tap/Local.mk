# Built inside a Firedancer checkout: build.sh copies this directory to
# src/app/afterglow-fd-tap/. It links the same libraries as the
# `firedancer` binary, so the topology it rebuilds is the validator's own.
ifdef FD_HAS_HOSTED
ifdef FD_HAS_THREADS
ifdef FD_HAS_ALLOCA
ifdef FD_HAS_DOUBLE
ifdef FD_ARCH_SUPPORTS_SANDBOX
$(call make-bin,afterglow-fd-tap,tap,fd_firedancer fdctl_shared fdctl_platform fd_discof fd_disco fd_choreo fd_flamenco fd_quic fd_tls fd_reedsol fd_waltz fd_tango fd_ballet fd_util)
endif
endif
endif
endif
endif
