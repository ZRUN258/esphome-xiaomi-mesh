"""Core coordinator, typed ConfigEntry alias, and shared entity helpers subpackage."""
from __future__ import annotations

from ._entity_base import (
    entity_unique_id,
    hub_device_info,
    is_group_device,
    iter_spec_properties,
    mesh_device_info,
    mibeacon_device_info,
    parse_restored_number,
    prune_unexposed_keys,
    strip_device_identifiers_from_config,
    update_config_entry_data,
)
from ._seq_store import MeshSeqJournal, SeqJournalCorruptError
from .coordinator import (
    RUNTIME_STORE_VERSION,
    XiaomiMeshConfigEntry,
    XiaomiMeshCoordinator,
    runtime_store_key,
)

__all__ = [
    "MeshSeqJournal",
    "RUNTIME_STORE_VERSION",
    "SeqJournalCorruptError",
    "XiaomiMeshConfigEntry",
    "XiaomiMeshCoordinator",
    "entity_unique_id",
    "hub_device_info",
    "is_group_device",
    "iter_spec_properties",
    "mesh_device_info",
    "mibeacon_device_info",
    "parse_restored_number",
    "prune_unexposed_keys",
    "runtime_store_key",
    "strip_device_identifiers_from_config",
    "update_config_entry_data",
]
