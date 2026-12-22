"""Combined verified X2J APP code regions."""

from __future__ import annotations

from .regions_pld import PLD_REGIONS
from .regions_runtime import RUNTIME_REGIONS
from .regions_system import SYSTEM_REGIONS

REGIONS = (*SYSTEM_REGIONS, *PLD_REGIONS, *RUNTIME_REGIONS)
