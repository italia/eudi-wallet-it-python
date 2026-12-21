from enum import Enum


class RemoteFlowType(Enum):
    SAME_DEVICE = "same_device"
    SAME_DEVICE_CROSS_USER_AGENT = "same_device_cross_user_agent"
    CROSS_DEVICE = "cross_device"

    def returns_redirect_uri_to_wallet(self) -> bool:
        """True only when Wallet-driven redirect_uri resumes the initiating session."""
        return self is RemoteFlowType.SAME_DEVICE
