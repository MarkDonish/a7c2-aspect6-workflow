"""Compatibility alias for callers using the historical Gate 1 transport name."""
import sys

if __package__:
    from . import usb_transport as _transport
else:
    import usb_transport as _transport

# Keep private names, mutable session state and monkeypatches shared with the implementation.
sys.modules[__name__] = _transport
