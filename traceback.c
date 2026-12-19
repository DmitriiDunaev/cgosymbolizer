// Copyright 2016 The Go Authors.  All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// +build cgo
// +build linux

#include "config.h"

#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <unwind.h>

struct unwind_data {
	uintptr_t* addrs;
	int        idx;
	int        max;
	uintptr_t  cfa;
};

static _Unwind_Reason_Code
unwind(struct _Unwind_Context* context, void* data)
{
	struct unwind_data* ud = (struct unwind_data*)data;
	uintptr_t cfa;
	uintptr_t pc;
	int ip_before_insn;

	if (ud->idx >= ud->max) {
		return _URC_END_OF_STACK;
	}

	if (ud->idx < 0) {
		ud->idx++;
		return _URC_NO_REASON;
	}

	cfa = _Unwind_GetCFA(context);
	if (ud->cfa == 0) {
		ud->cfa = (uintptr_t)(cfa);
	} else {
		// If we are no longer in a plausible stack range, give up.
		// Default thread stack size on GNU/Linux is 2MB, allow 1MB.
		// Remember we are on the system stack here.
		if (cfa < ud->cfa || cfa >= ud->cfa + (1 << 10)) {
			return _URC_END_OF_STACK;
		}
	}

	pc = _Unwind_GetIPInfo(context, &ip_before_insn);
	if (!ip_before_insn) {
		--pc;
	}
	ud->addrs[ud->idx] = pc;
	ud->idx++;
	if (ud->idx < ud->max) {
		ud->addrs[ud->idx] = 0;
	}
	return _URC_NO_REASON;
}

struct cgoTracebackArg {
	uintptr_t  context;
	uintptr_t  sigContext;
	uintptr_t* buf;
	uintptr_t  max;
};

static __thread sigjmp_buf* volatile unwind_env
	__attribute__((tls_model("initial-exec")));

// Gather addresses from the call stack.
void cgoTraceback(void* parg) {
	struct cgoTracebackArg* arg = (struct cgoTracebackArg*)(parg);
	struct unwind_data ud;
	sigset_t faults, saved;
	sigjmp_buf env;

	// The unwinder faulted: resume the first call with what it gathered.
	if (unwind_env != NULL) {
		siglongjmp(*unwind_env, 1);
	}

	// The list of addresses terminates at a 0.
	arg->buf[0] = 0;

	// We can only unwind the current stack.
	if (arg->context != 0) {
		return;
	}

	// Skip this frame, the runtime/cgo function, and the sigreturn frame.
	ud.idx = -3;
	ud.addrs = arg->buf;
	ud.max = arg->max;
	ud.cfa = 0;

	// The runtime calls us for every signal that interrupts C code. Wrong
	// unwind info at that PC, a wild PC or a smashed stack make the libgcc
	// unwinder fault: jump back here and let the runtime handle the
	// original signal. The unwinder holds no lock (_dl_find_object).
	sigemptyset(&faults);
	sigaddset(&faults, SIGSEGV);
	sigaddset(&faults, SIGBUS);
	pthread_sigmask(SIG_UNBLOCK, &faults, &saved);
	if (sigsetjmp(env, 0) == 0) {
		unwind_env = &env;
		_Unwind_Backtrace(unwind, (void*)&ud);
	}
	unwind_env = NULL;
	pthread_sigmask(SIG_SETMASK, &saved, NULL);
}
