/*
 * seccomp_vericull_probe.cpp - Reproducible Linux seccomp-bpf Capability Pinning Probe (Phase 14)
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Compiles on Linux with libseccomp-dev:
 *   g++ -std=c++17 -O2 -ffp-contract=off -I include native/vericull_core.cpp \
 *       tools/seccomp_vericull_probe.cpp -lseccomp -o seccomp_vericull_probe
 *
 * Installs strict SCMP_ACT_KILL_PROCESS default seccomp-bpf filter with an explicit 17-syscall
 * allowlist (zero network, zero process execution, zero filesystem-open syscalls) and executes:
 *   - "adjudicate": runs unmodified vericull_adjudicate_402 (expected rc=0, verdict=4)
 *   - "nc_socket" : attempts socket(AF_INET, SOCK_STREAM, 0) (expected kernel SIGSYS = -31)
 *   - "nc_execve" : attempts execve("/bin/true", ...)        (expected kernel SIGSYS = -31)
 *   - "nc_openat" : attempts openat(AT_FDCWD, "/etc/passwd") (expected kernel SIGSYS = -31)
 */
#include "vericull_core.h"
#include <fcntl.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int install_strict_seccomp(void) {
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) return -1;
    const int allow[] = {
        SCMP_SYS(read), SCMP_SYS(write), SCMP_SYS(fstat), SCMP_SYS(newfstatat),
        SCMP_SYS(brk), SCMP_SYS(mmap), SCMP_SYS(munmap), SCMP_SYS(mprotect), SCMP_SYS(madvise),
        SCMP_SYS(lseek), SCMP_SYS(close), SCMP_SYS(rt_sigreturn),
        SCMP_SYS(exit), SCMP_SYS(exit_group), SCMP_SYS(futex),
        SCMP_SYS(getrandom), SCMP_SYS(clock_gettime),
    };
    for (size_t i = 0; i < sizeof(allow) / sizeof(allow[0]); ++i) {
        if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow[i], 0) != 0) {
            seccomp_release(ctx);
            return -2;
        }
    }
    int rc = seccomp_load(ctx);
    seccomp_release(ctx);
    return rc;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "adjudicate";
    if (install_strict_seccomp() != 0) {
        fprintf(stderr, "seccomp_load failed\n");
        return 99;
    }
    if (strcmp(mode, "nc_socket") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        return (fd >= 0) ? 0 : 1;
    }
    if (strcmp(mode, "nc_execve") == 0) {
        char *const args[] = { (char *)"/bin/true", nullptr };
        execve("/bin/true", args, nullptr);
        return 1;
    }
    if (strcmp(mode, "nc_openat") == 0) {
        int fd = openat(AT_FDCWD, "/etc/passwd", O_RDONLY);
        return (fd >= 0) ? 0 : 1;
    }
    VericullGBDTTree t;
    memset(&t, 0, sizeof(t));
    t.num_nodes = 1;
    t.split_indices[0] = -1;
    t.left_children[0] = -1;
    t.right_children[0] = -1;
    t.base_weights[0] = 1.5f;
    float feats[36] = {0.0f};
    const uint8_t hay[] = "void f(char *d, const char *s) { strcpy(d, s); }";
    VericullClaim cl;
    memset(&cl, 0, sizeof(cl));
    memcpy(cl.needle, "strcpy", 6);
    cl.needle_len = 6;
    cl.span_start = 0;
    cl.span_end = (uint32_t)(sizeof(hay) - 1);
    cl.must_be_absent = 0;
    cl.lang_hint = 1;
    cl.magic = 0x56434E44u;
    VericullStageEvidence ev;
    memset(&ev, 0, sizeof(ev));
    ev.repro_passes = 10;
    ev.repro_attempts = 12;
    ev.s3_passes = 10;
    ev.s4_passes = 10;
    ev.has_s3_passes = 1;
    ev.has_s4_passes = 1;
    ev.stage_mask = 0x1F;
    VericullReport402 rep;
    memset(&rep, 0, sizeof(rep));
    int rc = vericull_adjudicate_402(
        hay, (uint32_t)(sizeof(hay) - 1), 1, &cl, 1, &t, 1, 0.0f, feats, 36,
        hay, 0, 787, nullptr, 0, &ev, &rep
    );
    if (rc < 0) return 50;
    printf("OK verdict=%d action=%d stage=%d quorum=%d seal=0x%016llx\n",
           rep.base.verdict_state, rep.base.router_action, rep.base.highest_stage,
           rep.base.repro_quorum_met, (unsigned long long)rep.base.provenance_seal_hash);
    fflush(stdout);
    return 0;
}
