//! Bounds and recording for keyless sandboxes.
//!
//! The `KeylessDeploy` system contract runs a deployment in an EVM of its own, nested in the
//! intercepted call, so an inspector on the outer EVM sees that call and nothing beneath it.
//! [`SandboxGuard`] is the hook mega-evm drives from inside the sandbox.

use std::{cell::RefCell, rc::Rc};

use alloy_primitives::{Address, U256};
use mega_evm::{
    ExternalEnvTypes, MegaContext,
    sandbox::{
        SandboxDb, SandboxEndOutcome, SandboxInspector, SandboxStartInfo,
        trace::{SandboxTracer, splice_sandbox_traces},
    },
};
use revm::{
    handler::FrameResult,
    interpreter::{CallInputs, CallOutcome, CreateInputs, CreateOutcome, FrameInput, Interpreter},
    primitives::Log,
};
use revm_inspectors::tracing::{TracingInspector, TracingInspectorConfig};

use super::{Admission, TraceBounds, aborted_call, aborted_create};

/// The sandbox counterpart of [`GuardInspector`](super::GuardInspector): enforces the same
/// [`TraceBounds`] on every sandbox step, frame, and log, and records what they admit.
pub(in crate::tracing_executor) struct SandboxGuard {
    bounds: Rc<RefCell<TraceBounds>>,
    /// Absent when the outer inspector has no arena to graft sandbox frames into.
    tracer: Option<SandboxTracer>,
}

impl SandboxGuard {
    /// `config` is the configuration of the arena the recording is grafted into.
    pub(super) fn new(
        bounds: Rc<RefCell<TraceBounds>>,
        config: Option<TracingInspectorConfig>,
    ) -> Self {
        Self { bounds, tracer: config.map(SandboxTracer::new) }
    }

    /// Moves the finished recording, if any, under the call in `outer` that started the sandbox.
    pub(super) fn splice_into(&mut self, outer: &mut TracingInspector) {
        if let Some(tracer) = &mut self.tracer {
            splice_sandbox_traces(outer, tracer);
        }
    }

    /// The recorder, while the bounds let events through to it.
    fn forwarding(&mut self) -> Option<&mut SandboxTracer> {
        if self.bounds.borrow().forwarding() { self.tracer.as_mut() } else { None }
    }
}

impl<E: ExternalEnvTypes> SandboxInspector<E> for SandboxGuard {
    fn initialize_interp(
        &mut self,
        interp: &mut Interpreter,
        context: &mut MegaContext<SandboxDb<'_>, E>,
    ) {
        if self.bounds.borrow_mut().enter_interp(interp) &&
            let Some(tracer) = &mut self.tracer
        {
            tracer.initialize_interp(interp, context);
        }
    }

    fn step(&mut self, interp: &mut Interpreter, context: &mut MegaContext<SandboxDb<'_>, E>) {
        if self.bounds.borrow_mut().enter_step(interp, context) &&
            let Some(tracer) = &mut self.tracer
        {
            tracer.step(interp, context);
        }
    }

    fn step_end(&mut self, interp: &mut Interpreter, context: &mut MegaContext<SandboxDb<'_>, E>) {
        let (forwarding, budgeted) = self.bounds.borrow().ending_step();
        if forwarding {
            if let Some(tracer) = &mut self.tracer {
                tracer.step_end(interp, context);
            }
            if budgeted {
                self.bounds.borrow_mut().leave_step(interp, context);
            }
        }
    }

    fn log(&mut self, context: &mut MegaContext<SandboxDb<'_>, E>, log: Log) {
        if self.bounds.borrow_mut().admit(true) == Admission::Record &&
            let Some(tracer) = &mut self.tracer
        {
            tracer.log(context, log);
        }
    }

    fn log_full(
        &mut self,
        interp: &mut Interpreter,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        log: Log,
    ) {
        if self.bounds.borrow_mut().enter_log(interp) &&
            let Some(tracer) = &mut self.tracer
        {
            tracer.log_full(interp, context, log);
        }
    }

    fn frame_start(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        input: &mut FrameInput,
    ) -> Option<FrameResult> {
        self.forwarding()?.frame_start(context, input)
    }

    fn frame_end(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        input: &FrameInput,
        result: &mut FrameResult,
    ) {
        if let Some(tracer) = self.forwarding() {
            tracer.frame_end(context, input, result);
        }
    }

    fn call(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        inputs: &mut CallInputs,
    ) -> Option<CallOutcome> {
        let admission = self.bounds.borrow_mut().admit(false);
        match admission {
            Admission::Refuse => Some(aborted_call(inputs)),
            Admission::Unrecorded => None,
            Admission::Record => self.tracer.as_mut()?.call(context, inputs),
        }
    }

    fn call_end(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        inputs: &CallInputs,
        outcome: &mut CallOutcome,
    ) {
        if let Some(tracer) = self.forwarding() {
            tracer.call_end(context, inputs, outcome);
        }
    }

    fn create(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        inputs: &mut CreateInputs,
    ) -> Option<CreateOutcome> {
        let admission = self.bounds.borrow_mut().admit(false);
        match admission {
            Admission::Refuse => Some(aborted_create()),
            Admission::Unrecorded => None,
            Admission::Record => self.tracer.as_mut()?.create(context, inputs),
        }
    }

    fn create_end(
        &mut self,
        context: &mut MegaContext<SandboxDb<'_>, E>,
        inputs: &CreateInputs,
        outcome: &mut CreateOutcome,
    ) {
        if let Some(tracer) = self.forwarding() {
            tracer.create_end(context, inputs, outcome);
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        if let Some(tracer) = self.forwarding() {
            SandboxInspector::<E>::selfdestruct(tracer, contract, target, value);
        }
    }

    fn sandbox_start(&mut self, info: &SandboxStartInfo) {
        if let Some(tracer) = self.forwarding() {
            SandboxInspector::<E>::sandbox_start(tracer, info);
        }
    }

    fn sandbox_end(&mut self, outcome: &SandboxEndOutcome) {
        if let Some(tracer) = self.forwarding() {
            SandboxInspector::<E>::sandbox_end(tracer, outcome);
        }
    }
}

#[cfg(test)]
mod tests;
