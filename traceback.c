// Copyright 2016 The Go Authors.  All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// +build cgo
// +build linux

#include "config.h"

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

static __thread volatile sig_atomic_t unwinding
	__attribute__((tls_model("initial-exec")));

// Gather addresses from the call stack.
void cgoTraceback(void* parg) {
	struct cgoTracebackArg* arg = (struct cgoTracebackArg*)(parg);
	struct unwind_data ud;
	sigset_t faults, saved;

	// The unwinder faulted on a broken stack and the runtime signal
	// handler called us again. Leave the addresses gathered so far.
	if (unwinding) {
		return;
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

	// The libgcc unwinder reads the code at a PC it has no unwind info
	// for and follows return addresses from the stack. A wild PC or a
	// smashed stack makes it fault inside the signal handler, where the
	// kernel kills the process without a report. Unblock the fault
	// signals so that the runtime handler reports the crash instead.
	sigemptyset(&faults);
	sigaddset(&faults, SIGSEGV);
	sigaddset(&faults, SIGBUS);
	unwinding = 1;
	pthread_sigmask(SIG_UNBLOCK, &faults, &saved);
	_Unwind_Backtrace(unwind, (void*)&ud);
	pthread_sigmask(SIG_SETMASK, &saved, NULL);
	unwinding = 0;
}
