//! Bidirectional A2A v0.3.0 <-> v1.0.1 interoperability layer covering Agent Cards, data model
//! objects (`Part`, `TaskState`, `Role`, `Message`, `Task`, streaming events, push configs),
//! JSON-RPC method mapping, and `A2A-Version` negotiation.

pub mod card;
pub mod messages;
pub mod methods;
pub mod stream;

pub use card::{
    DetectedCardVersion, MAX_EXPANDED_SECURITY_REQUIREMENTS, V03AgentCapabilities, V03AgentCard,
    V03AgentInterface, V03AgentSkill, V03AuthorizationCodeOAuthFlow, V03OAuthFlows,
    V03SecurityScheme, normalize_protocol_version, parse_agent_card_any_version, v1_card_to_v03,
    v03_card_to_v1,
};
pub use messages::{
    V03Artifact, V03FileContent, V03Message, V03Part, V03Role, V03Task, V03TaskState, V03TaskStatus,
};
pub use methods::{A2aMethod, ProtocolVersion, map_v1_method_to_v03, map_v03_method_to_v1};
pub use stream::{
    V03MessageSendConfiguration, V03MessageSendParams, V03PushNotificationAuthenticationInfo,
    V03PushNotificationConfig, V03StreamEvent, V03TaskPushNotificationConfig,
    v1_send_response_to_v03, v03_send_response_to_v1,
};
