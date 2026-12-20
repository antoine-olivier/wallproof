"""wallproof: Exact IPv4/IPv6 firewall equivalence, shadowing, and security invariant prover."""

from .analysis import fmt_witness, ip_cidrs, run_diff, run_shadow, run_verify
from .cli import main
from .fdd import diff_family, family_rules, prep_policy, prune, shadow_family, sweep_events
from .iptables import looks_like_iptables, parse_iptables_save
from .models import (
    IP,
    PNAME,
    PORT_PROTOS,
    PORTS,
    PROTOS,
    UNSUP,
    VERSION,
    BudgetExceeded,
    tick,
    validate_family_rules,
    validate_raw_rules,
)
from .parsers import make_rule, net_range, parse_addr, parse_aws_json, parse_policy, parse_port, parse_proto, port_span
from .sarif import build_sarif, write_sarif
from .svg import render_svg

__version__ = VERSION

__all__ = [
    "BudgetExceeded",
    "IP",
    "PNAME",
    "PORT_PROTOS",
    "PORTS",
    "PROTOS",
    "UNSUP",
    "VERSION",
    "__version__",
    "build_sarif",
    "diff_family",
    "family_rules",
    "fmt_witness",
    "ip_cidrs",
    "looks_like_iptables",
    "main",
    "make_rule",
    "net_range",
    "parse_addr",
    "parse_aws_json",
    "parse_iptables_save",
    "parse_policy",
    "parse_port",
    "parse_proto",
    "port_span",
    "prep_policy",
    "prune",
    "render_svg",
    "run_diff",
    "run_shadow",
    "run_verify",
    "shadow_family",
    "sweep_events",
    "tick",
    "validate_family_rules",
    "validate_raw_rules",
    "write_sarif",
]
