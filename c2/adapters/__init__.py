from .cobaltstrike import CobaltStrikeAdapter
from .sliver import SliverAdapter
from .adaptix import AdaptixAdapter
from .havoc import HavocAdapter
from .mythic import MythicAdapter
from .bruteratel import BruteRatelAdapter
from .metasploit import MetasploitAdapter
from .empire import EmpireAdapter

ADAPTERS = {
    "cobaltstrike": CobaltStrikeAdapter,
    "sliver": SliverAdapter,
    "adaptix": AdaptixAdapter,
    "havoc": HavocAdapter,
    "mythic": MythicAdapter,
    "bruteratel": BruteRatelAdapter,
    "metasploit": MetasploitAdapter,
    "empire": EmpireAdapter,
}


def get_adapter(name, cfg=None):
    cls = ADAPTERS.get(name.lower())
    if cls is None:
        raise KeyError("unknown C2 adapter: %s (available: %s)" % (name, ", ".join(sorted(ADAPTERS))))
    return cls(name, cfg)
