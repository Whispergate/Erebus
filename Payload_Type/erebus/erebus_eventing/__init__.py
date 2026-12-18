"""Erebus eventing container package.

Imports use absolute package paths ('from erebus_eventing import ...')
because Mythic puts Payload_Type/erebus on PYTHONPATH inside the container.
"""

from erebus_eventing.eventing import ErebusEventing

__all__ = ["ErebusEventing"]
