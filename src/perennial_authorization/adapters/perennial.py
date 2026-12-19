"""Public Perennial SDK hooks and dispatch guards.

The SDK alone owns its run, tool, pending-job and transcript lifecycle. This
adapter journals authorization actions and guards the handler immediately before
an effect. It never runs a tool inside an authorization hook.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from perennial_agent import (
    CompletionRequest,
    RecoveryRequired,
    ToolCompleted,
    ToolContext,
    ToolDecision,
    ToolHooks,
    ToolPending,
    ToolRejected,
    ToolRequest,
    ToolResult,
    ToolSpec,
)
from perennial_authorization_contracts import (
    ActionEnvelope,
    ArtifactRef,
    ClaimRequest,
    ExecutionReceipt,
    Identifier,
    RunLink,
    Sha256,
    StrictModel,
    canonical_bytes,
    content_digest,
)
from pydantic import AwareDatetime, Field

from perennial_authorization.adapters.harness import ProviderPreparation
from perennial_authorization.identity import Principal


@dataclass(frozen=True, slots=True)
class DispatchAuthorization:
    """Exact current effect context for a trusted handler's host gateway.

    The fence is an operation identity, not a bearer credential. The gateway
    must authenticate its caller and enforce its own resource permissions/CAS.
    """

    action: ActionEnvelope
    claim: ClaimRequest
    dispatch_token: str
    principal: Principal


_dispatch_authorization: ContextVar[DispatchAuthorization | None] = ContextVar(
    "perennial_authorization_dispatch", default=None
)


def current_dispatch_authorization() -> DispatchAuthorization:
    """Read the exact action/fence during a guarded handler; unavailable outside."""
    authorization = _dispatch_authorization.get()
    if authorization is None:
        raise RuntimeError("No guarded effect is executing in this context.")
    return authorization


class SDKProfile(StrictModel):
    environment_id: Identifier = Field(description="Unique identity of this SDK database deployment.")
    partition: Identifier = Field(description="Immutable SDK execution partition.")
    profile_revision: Identifier = Field(description="Registered callback and policy routing revision.")


def tool_dispatch_schema(
    tool_name: str,
    implementation_sha256: str,
    arguments_schema: dict[str, Any],
) -> dict[str, Any]:
    """Schema for everything a reviewer authorizes about one tool invocation.

    Register this schema as an immutable ``tool.dispatch`` schema before running
    an SDK. The arguments schema must itself satisfy trusted schema validation.
    """
    argument_document = copy.deepcopy(arguments_schema)

    def rebase_local_references(value: Any) -> None:
        if isinstance(value, dict):
            reference = value.get("$ref")
            if reference == "#" or isinstance(reference, str) and reference.startswith("#/"):
                value["$ref"] = "#/properties/arguments" + reference[1:]
            for child in value.values():
                rebase_local_references(child)
        elif isinstance(value, list):
            for child in value:
                rebase_local_references(child)

    rebase_local_references(argument_document)
    return {
        "type": "object",
        "description": "Exact tool implementation, execution mode and validated arguments.",
        "additionalProperties": False,
        "required": ["tool", "implementation_sha256", "execution_mode", "arguments"],
        "properties": {
            "tool": {"type": "string", "const": tool_name, "description": "Registered tool name."},
            "implementation_sha256": {
                "type": "string",
                "const": implementation_sha256,
                "description": "Digest of the exact deployed trusted tool implementation.",
            },
            "execution_mode": {
                "type": "string",
                "enum": ["foreground", "background"],
                "description": "Invocation mode selected by the SDK and bound into this action.",
            },
            "arguments": {**argument_document, "description": "Exact validated tool arguments."},
        },
    }


class ToolBinding(StrictModel):
    """Trusted host registration; no field here comes from model arguments."""

    name: Identifier = Field(description="Registered SDK tool name.")
    implementation_sha256: Sha256 = Field(description="Exact tool implementation binding.")
    arguments_schema: dict[str, Any] = Field(description="Registered, closed object argument schema.")
    target_id: Identifier = Field(description="Trusted destination resource.")
    target_environment: Identifier = Field(description="Trusted destination environment.")
    expected_target_revision: str | None = Field(default=None, description="Exact required host revision.")
    policy_revision: Identifier = Field(description="Immutable selected policy revision.")
    requester: Principal = Field(description="Trusted host principal corresponding to this SDK actor.")
    executor: Principal = Field(description="Transport-authenticated host executor principal.")
    provider_id: Identifier = Field(default="local", description="Explicit trusted provider selection.")
    review_deadline: AwareDatetime | None = Field(
        default=None, description="Null preserves unlimited local human waiting."
    )
    evidence: tuple[ArtifactRef, ...] = Field(
        default=(), description="Retained exact artifacts shown to reviewers."
    )

    @property
    def payload_schema(self) -> dict[str, Any]:
        return tool_dispatch_schema(self.name, self.implementation_sha256, self.arguments_schema)

    @property
    def digest(self) -> str:
        # Credentials and current scopes are deliberately not stable implementation
        # identity. They are reloaded at dispatch rather than embedded in an action.
        return content_digest(
            {
                "name": self.name,
                "implementation_sha256": self.implementation_sha256,
                "schema_sha256": content_digest(self.payload_schema),
                "target_id": self.target_id,
                "target_environment": self.target_environment,
                "expected_target_revision": self.expected_target_revision,
                "policy_revision": self.policy_revision,
                "provider_id": self.provider_id,
                "actor": self.requester.actor.model_dump(mode="json"),
                "review_deadline": self.review_deadline.isoformat() if self.review_deadline else None,
                "evidence": [ref.model_dump(mode="json") for ref in self.evidence],
            }
        )


def execution_identity(
    environment_id: str, owner_id: str, execution_key: str, authorization_request_id: str
) -> str:
    return hashlib.sha256(
        canonical_bytes(
            {
                "environment_id": environment_id,
                "owner_id": owner_id,
                "execution_key": execution_key,
                "authorization_request_id": authorization_request_id,
            }
        )
    ).hexdigest()


CompletionAuthorizer = Callable[[CompletionRequest], Awaitable[bool]]
BeforeTool = Callable[[ToolRequest], Awaitable[ToolDecision]]


def compose_before_tool(*callbacks: BeforeTool) -> BeforeTool:
    """Evaluate all configured gates with explicit deny precedence.

    More than one independent deferral authority is refused: one SDK deferral
    cannot faithfully represent separate human approvals. Compose local deny /
    allow policy gates with one durable review bridge. Exceptions fail closed in
    the SDK; a gate never receives another gate's mutable request object.
    """
    if not callbacks:
        raise ValueError("At least one policy gate is required.")

    async def before(request: ToolRequest) -> ToolDecision:
        waiting: ToolDecision | None = None
        for callback in callbacks:
            decision = await callback(copy.deepcopy(request))
            if not isinstance(decision, ToolDecision):
                raise TypeError("Every policy gate must return ToolDecision.")
            if decision.kind == "deny":
                return decision
            if decision.kind == "defer":
                if waiting is not None:
                    return ToolDecision.deny(
                        "Multiple independent review gates require one coordinated policy.",
                        code="ReviewGateConflict",
                    )
                waiting = decision
        return waiting if waiting is not None else ToolDecision.allow()

    return before


class PerennialBridge:
    """Durable bounded hook bridge and mandatory actual-executor wrapper."""

    def __init__(
        self,
        service: Any,
        profile: SDKProfile,
        bindings: Sequence[ToolBinding],
        *,
        prepare_provider: ProviderPreparation | None = None,
        completion_authorizer: CompletionAuthorizer | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.service = service
        self.profile = profile.model_copy(deep=True)
        self.bindings: Mapping[str, ToolBinding] = MappingProxyType(
            {item.name: item.model_copy(deep=True) for item in bindings}
        )
        if len(self.bindings) != len(bindings):
            raise ValueError("Tool names must be unique in an SDK profile.")
        for item in self.bindings.values():
            if item.requester.owner_id != item.executor.owner_id:
                raise ValueError("The executor and requester must share an owner.")
        self.prepare_provider = prepare_provider
        self.completion_authorizer = completion_authorizer
        self.clock = clock

    def build_action(self, request: ToolRequest) -> ActionEnvelope:
        binding = self.bindings.get(request.tool_name)
        if binding is None:
            raise PermissionError("This tool has no trusted authorization binding.")
        if request.owner_id != binding.requester.owner_id:
            raise PermissionError("The SDK owner does not match the trusted requester.")
        if binding.requester.agent_id is not None and request.agent_id != binding.requester.agent_id:
            raise PermissionError("The SDK agent identity does not match the trusted requester.")
        if request.identity is not None and (
            request.identity.agent_profile_revision is not None
            and request.identity.agent_profile_revision != self.profile.profile_revision
        ):
            raise PermissionError("The SDK execution identity belongs to another profile.")
        stable = execution_identity(
            self.profile.environment_id,
            request.owner_id,
            request.execution_key,
            request.authorization_request_id,
        )
        return ActionEnvelope(
            request_id=f"sdk-action:{stable}",
            action_kind="tool.dispatch",
            actor=binding.requester.actor,
            run=RunLink(
                environment_id=self.profile.environment_id,
                conversation_id=request.conversation_id,
                run_id=request.run_id,
                message_id=request.message_id,
                tool_call_id=request.tool_call_id,
                execution_key=request.execution_key,
                sdk_authorization_request_id=request.authorization_request_id,
            ),
            target_id=binding.target_id,
            target_environment=binding.target_environment,
            expected_target_revision=binding.expected_target_revision,
            payload={
                "tool": request.tool_name,
                "implementation_sha256": binding.implementation_sha256,
                "execution_mode": request.execution_mode,
                "arguments": copy.deepcopy(request.arguments),
            },
            payload_schema_sha256=content_digest(binding.payload_schema),
            evidence=binding.evidence,
            policy_revision=binding.policy_revision,
            review_deadline=binding.review_deadline,
        )

    async def before_tool(self, request: ToolRequest) -> ToolDecision:
        action = self.build_action(request)
        binding = self.bindings[request.tool_name]
        digest = content_digest(action)
        link = {
            "environment_id": self.profile.environment_id,
            "execution_key": request.execution_key,
            "sdk_authorization_request_id": request.authorization_request_id,
            "conversation_id": request.conversation_id,
            "run_id": request.run_id,
            "tool_call_id": request.tool_call_id,
            "partition": self.profile.partition,
            "profile_revision": self.profile.profile_revision,
            "tool_binding": binding.digest,
            "tool_name": request.tool_name,
            "message_id": request.message_id,
            "action_sha256": digest,
            "execution_mode": request.execution_mode,
        }
        # Local durable transaction only. The selected remote provider is delivered
        # from the service outbox, never contacted by the decision hook.
        receipt = await self.service.submit(
            binding.requester,
            action,
            action.request_id,
            provider_id=binding.provider_id,
            sdk_link=link,
        )
        metadata = {"approval_action_id": receipt.request_id, "action_sha256": digest}
        if receipt.state == "pending":
            return ToolDecision.defer("Awaiting review of the exact action.", metadata=metadata)
        await self.service.mark_sdk_link(
            action.actor.owner_id,
            self.profile.environment_id,
            request.execution_key,
            request.authorization_request_id,
            state="direct",
        )
        if receipt.state == "approved":
            return ToolDecision.allow(metadata=metadata)
        return ToolDecision.deny("The exact action was not approved.", code="ActionDenied", metadata=metadata)

    def hooks(self, existing: ToolHooks | None = None, *, timeout_seconds: float = 5.0) -> ToolHooks:
        """Preserve application observers and combine completion authentication."""
        before = self.before_tool
        if existing is not None and existing.before_tool is not None:
            before = compose_before_tool(existing.before_tool, before)

        async def authorize(request: CompletionRequest) -> bool:
            if not await self.authorize_completion(request):
                return False
            if existing is not None and existing.authorize_completion is not None:
                return bool(await existing.authorize_completion(request))
            return True

        return ToolHooks(
            before_tool=before,
            after_tool=existing.after_tool if existing else None,
            on_tool_error=existing.on_tool_error if existing else None,
            authorize_completion=authorize,
            timeout_seconds=min(timeout_seconds, existing.timeout_seconds) if existing else timeout_seconds,
            metadata=copy.deepcopy(existing.metadata) if existing else {},
        )

    def guard_tool(self, spec: ToolSpec) -> ToolSpec:
        """Wrap the actual ToolSpec handler, preserving SDK execution semantics.

        An ExecutionAdapter has its own accepted-operation lifecycle. Wrap its
        host operation core with OperationGuard instead of pretending an adapter
        is a Python handler. Foreground/background/pending handler returns are
        all supported here with the original completion policy intact.
        """
        if spec.name not in self.bindings:
            raise ValueError("Register a trusted binding before guarding a tool.")
        if spec.handler is None or spec.adapter is not None:
            raise ValueError("Adapter-backed tools must guard their host operation core with OperationGuard.")
        actual_schema = (
            spec.arguments if isinstance(spec.arguments, dict) else spec.arguments.model_json_schema()
        )
        if content_digest(actual_schema) != content_digest(self.bindings[spec.name].arguments_schema):
            raise ValueError("The SDK tool argument schema differs from the reviewed schema.")

        async def guarded(arguments: dict[str, Any], controller: Any, context: ToolContext):
            reviewed_arguments = copy.deepcopy(arguments)

            async def invoke():
                positional = (
                    (reviewed_arguments, controller, context)
                    if spec.pass_context
                    else (reviewed_arguments, controller)
                )
                if inspect.iscoroutinefunction(spec.handler):
                    return await spec.handler(*positional)
                value = await asyncio.to_thread(spec.handler, *positional)
                return await value if inspect.isawaitable(value) else value

            return await self._dispatch(spec.name, reviewed_arguments, context, invoke)

        # The SDK's public ToolSpec version participates in its immutable profile
        # fingerprint. Changing a host binding must therefore use a new partition
        # or fail registration, even if the original callback name stayed the same.
        version = content_digest(
            {
                "version": spec.version,
                "authorization_binding": self.bindings[spec.name].digest,
                "profile": self.profile.model_dump(mode="json"),
            }
        )
        return replace(spec, handler=guarded, pass_context=True, version=version)

    def guard_callback(self, tool_name: str, callback: Callable[..., Awaitable[Any]]):
        """Guard SDK run_command/execute_skill callbacks receiving ToolContext."""
        if tool_name not in self.bindings:
            raise ValueError("Register a trusted binding before guarding a callback.")

        async def guarded(arguments: dict[str, Any], context: ToolContext):
            reviewed_arguments = copy.deepcopy(arguments)

            async def invoke():
                if inspect.iscoroutinefunction(callback):
                    return await callback(reviewed_arguments, context)
                value = await asyncio.to_thread(callback, reviewed_arguments, context)
                return await value if inspect.isawaitable(value) else value

            return await self._dispatch(tool_name, reviewed_arguments, context, invoke)

        return guarded

    async def _dispatch(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: ToolContext,
        invoke: Callable[[], Awaitable[Any]],
    ) -> Any:
        binding = self.bindings[tool_name]
        request: ClaimRequest | None = None
        action: ActionEnvelope | None = None
        try:
            if context.owner_id != binding.requester.owner_id:
                raise PermissionError("The SDK execution owner changed.")
            link = await self.service.get_sdk_link(
                context.owner_id, self.profile.environment_id, context.execution_key
            )
            if link is None:
                raise PermissionError("This execution has no durable authorization binding.")
            self._validate_link(link, binding, context)
            detail = await self.service.detail(binding.executor, link["request_id"])
            action = detail.action
            if detail.receipt.execution_state in {"succeeded", "failed", "uncertain"}:
                raise RecoveryRequired(context.execution_key)
            if (
                canonical_bytes({"arguments": action.payload.get("arguments")})
                != canonical_bytes({"arguments": arguments})
                or action.payload.get("tool") != tool_name
                or action.payload.get("implementation_sha256") != binding.implementation_sha256
                or content_digest(action) != link["action_sha256"]
            ):
                raise PermissionError("The dispatched tool does not match the canonical reviewed action.")
            stable = execution_identity(
                self.profile.environment_id,
                context.owner_id,
                context.execution_key,
                link["sdk_authorization_request_id"],
            )
            request = ClaimRequest(
                execution_id=f"sdk-effect:{stable}",
                action_sha256=content_digest(action),
                expected_target_revision=action.expected_target_revision,
            )
            claim = await self.service.claim(binding.executor, action.request_id, request)
            if claim.state == "claimed":
                await self.service.check_dispatch(binding.executor, action.request_id, request)
            if detail.provider_id != "local":
                if self.prepare_provider is None:
                    raise PermissionError("The selected provider has not authorized execution start.")
                consumption = await self.prepare_provider(binding.executor, detail, request)
                await self.service.confirm_provider_consumption(
                    context.owner_id, action.request_id, request.execution_id, consumption
                )
            await self.service.check_dispatch(binding.executor, action.request_id, request)
            started = await self.service.mark_dispatch_started(
                binding.executor, action.request_id, request
            )
            dispatch_token = started.dispatch_fence
        except Exception as exc:
            if isinstance(exc, RecoveryRequired):
                raise
            if getattr(exc, "code", None) == "dispatch_already_started":
                raise RecoveryRequired(context.execution_key) from exc
            # Only this pre-effect branch may promise that no new effect occurred.
            return ToolRejected(
                "Current authorization refused this effect before dispatch.", code="DispatchBlocked"
            )

        assert request is not None and action is not None
        context_token = _dispatch_authorization.set(
            DispatchAuthorization(action.model_copy(deep=True), request, dispatch_token, binding.executor)
        )
        try:
            value = await invoke()
            if isinstance(value, ToolPending):
                await self.service.record_sdk_acceptance(
                    context.owner_id,
                    self.profile.environment_id,
                    context.execution_key,
                    external_job_id=value.external_job_id,
                    executor_ref=value.executor_ref,
                )
                # The SDK receives ToolPending only after a real host accepted work
                # and the immutable acceptance was journaled. It owns the wait.
                return value
            if isinstance(value, ToolRejected):
                await self._record(binding, action, request, "failed")
                return value
            interpreted = value.result if isinstance(value, ToolCompleted) else ToolResult.from_value(value)
            await self._record(binding, action, request, "failed" if interpreted.is_error else "succeeded")
            return value
        except BaseException as exc:
            await self._record_uncertain(binding, action, request)
            if isinstance(exc, asyncio.CancelledError):
                raise
            if not isinstance(exc, Exception):
                raise
            raise RecoveryRequired(context.execution_key) from exc
        finally:
            _dispatch_authorization.reset(context_token)

    def _validate_link(self, link: dict[str, Any], binding: ToolBinding, context: ToolContext) -> None:
        expected = {
            "environment_id": self.profile.environment_id,
            "owner_id": context.owner_id,
            "partition": self.profile.partition,
            "profile_revision": self.profile.profile_revision,
            "conversation_id": context.conversation_id,
            "run_id": context.run_id,
            "tool_call_id": context.call_id,
            "tool_binding": binding.digest,
        }
        if any(link.get(key) != value for key, value in expected.items()):
            raise PermissionError("The SDK action belongs to a different immutable binding.")
        if context.identity is not None and (
            context.identity.agent_profile_revision is not None
            and context.identity.agent_profile_revision != self.profile.profile_revision
        ):
            raise PermissionError("The executor's profile revision changed.")
        if binding.requester.agent_id is not None and context.agent_id != binding.requester.agent_id:
            raise PermissionError("The executor's agent identity changed.")

    async def _record(
        self, binding: ToolBinding, action: ActionEnvelope, request: ClaimRequest, state: str
    ) -> None:
        await self.service.report_execution(
            binding.executor,
            action.request_id,
            ExecutionReceipt(
                execution_id=request.execution_id,
                request_id=action.request_id,
                action_sha256=request.action_sha256,
                state=state,
                recorded_at=self.clock(),
            ),
        )

    async def _record_uncertain(
        self, binding: ToolBinding, action: ActionEnvelope, request: ClaimRequest
    ) -> None:
        try:
            async with asyncio.timeout(5):
                await self._record(binding, action, request, "uncertain")
        except Exception:
            # The started intent itself is durable and blocks another dispatch.
            return

    async def authorize_completion(self, request: CompletionRequest) -> bool:
        if self.completion_authorizer is None or request.owner_id is None:
            return False
        if not await self.completion_authorizer(request):
            return False
        link = await self.service.get_sdk_link(
            request.owner_id, self.profile.environment_id, request.execution_key
        )
        if link is None:
            return False
        accepted = link.get("accepted_job")
        if not isinstance(accepted, dict):
            return False
        for key, value in {
            "owner_id": request.owner_id,
            "conversation_id": request.conversation_id,
            "run_id": request.run_id,
            "partition": self.profile.partition,
            "profile_revision": self.profile.profile_revision,
        }.items():
            if link.get(key) != value:
                return False
        for key, value in {
            "external_job_id": request.external_job_id,
            "executor_ref": request.executor_ref,
        }.items():
            stored = accepted.get(key)
            if value is None or stored is None:
                if value != stored:
                    return False
            elif not hmac.compare_digest(str(stored).encode(), str(value).encode()):
                return False
        return True

    async def complete_pending(
        self,
        router: Any,
        principal: Principal,
        *,
        execution_key: str,
        result: ToolResult,
        external_job_id: str,
        executor_ref: str | None,
        receipt: ExecutionReceipt,
    ) -> Any:
        """Idempotently reconcile a real job result into SDK and authorization.

        ``router`` is an SDKRouter pinned to the original environment/profile.
        The transport authenticates ``principal`` and supplies a durable receipt
        with a stable timestamp. If either acknowledgement is lost, repeat this
        exact call: the SDK deduplicates the tool result and the service the
        execution receipt. No effect runs in this method.
        """
        link = await self.service.get_sdk_link(principal.owner_id, self.profile.environment_id, execution_key)
        if link is None or receipt.request_id != link["request_id"]:
            raise PermissionError("The completion does not belong to this action.")
        detail = await self.service.detail(principal, link["request_id"])
        binding = self.bindings.get(link["tool_name"])
        if binding is None or principal.principal_id != binding.executor.principal_id:
            raise PermissionError("The completion caller is not the registered executor.")
        if receipt.state not in {"succeeded", "failed"} or (receipt.state == "failed") != result.is_error:
            raise ValueError("A completion requires a matching definitive result receipt.")
        if receipt.action_sha256 != content_digest(detail.action):
            raise PermissionError("The completion receipt binds a different action.")
        expected_execution = "sdk-effect:" + execution_identity(
            self.profile.environment_id,
            principal.owner_id,
            execution_key,
            link["sdk_authorization_request_id"],
        )
        if receipt.execution_id != expected_execution:
            raise PermissionError("The completion receipt binds a different effect attempt.")
        scope = await router.scope(link)
        outcome = await scope.submit_tool_result(
            link["conversation_id"],
            execution_key=execution_key,
            result=result,
            external_job_id=external_job_id,
            executor_ref=executor_ref,
            completed_by=principal.principal_id,
        )
        await self.service.report_execution(principal, receipt.request_id, receipt)
        return outcome
