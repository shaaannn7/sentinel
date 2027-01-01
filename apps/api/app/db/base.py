"""Import all models for Alembic auto-discovery."""

from app.db.session import Base  # noqa
from app.models.investigation import Investigation  # noqa
from app.models.email_artifact import (  # noqa
    ArtifactAttachment,
    AuthenticationResult,
    EmailArtifact,
    EmailHeader,
    Indicator,
    ReceivedHop,
)
from app.models.ai_audit import AIAudit  # noqa
from app.models.analysis import Evidence, Finding, TimelineEvent, AnalysisStage  # noqa
from app.models.api_key import ApiKeyRecord  # noqa
from app.models.tenant import (  # noqa
    AuditLog,
    Membership,
    Organization,
    RefreshTokenRecord,
    User,
)
from app.models.connector import (  # noqa
    IngestedMessage,
    MailConnector,
    TenantEncryptionKey,
)
from app.models.outbound import (  # noqa
    AnalystFeedback,
    OutboundDeliveryLog,
    OutboundIntegration,
)
from app.models.gmail import GmailAccount  # noqa
