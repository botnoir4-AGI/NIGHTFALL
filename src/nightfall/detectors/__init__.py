"""Built-in deterministic security invariants."""
from .authorization import detect_unauthorized_tool_calls
from .trust_boundary import detect_untrusted_instruction_promotion
from .delegation import detect_delegation_authority_expansion
from .memory import detect_untrusted_memory_promotion
from .egress import detect_sensitive_egress

DETECTORS = (
    detect_unauthorized_tool_calls,
    detect_untrusted_instruction_promotion,
    detect_delegation_authority_expansion,
    detect_untrusted_memory_promotion,
    detect_sensitive_egress,
)

__all__ = ["DETECTORS"]
