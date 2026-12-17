package catalog

// table is the catalogue in catalogue order. It is never handed out: All returns copies.
//
// ID, Profile, Title, Level, Refs, Draft and Requires are pinned by tests/data/catalog.json. The
// other lists describe spec section 4 in terms of the target roles of the target file.
var table = []Entry{
	{
		ID: "CORE-01", Profile: Core, Title: "Valid exchange returns the required members", Level: Must,
		Refs: []string{"RFC8693#section-2.2.1"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"users.user_1 can obtain a subject token through clients.agent_a.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange with grant_type, subject_token and subject_token_type.",
		},
		Assertions: []string{"The response is 200 and has non-empty access_token, issued_token_type and token_type members."},
	},
	{
		ID: "CORE-02", Profile: Core, Title: "Missing subject_token rejected", Level: Must,
		Refs:          []string{"RFC8693#section-2.1", "RFC8693#section-2.2.2"},
		Preconditions: []string{"clients.agent_a may use the token-exchange grant."},
		Steps:         []string{"As agent_a, send a token exchange with subject_token_type and without subject_token."},
		Assertions:    []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "CORE-03", Profile: Core, Title: "Missing subject_token_type rejected", Level: Must,
		Refs: []string{"RFC8693#section-2.1", "RFC8693#section-2.2.2"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"users.user_1 can obtain a subject token through clients.agent_a.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange with subject_token and without subject_token_type.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "CORE-04", Profile: Core, Title: "actor_token without actor_token_type rejected", Level: Must,
		Refs:     []string{"RFC8693#section-2.1", "RFC8693#section-2.2.2"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
			"users.user_1 can obtain a subject token through clients.agent_a.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and an actor token for agent_a.",
			"As agent_a, send a token exchange with the subject token and actor_token but without actor_token_type.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "CORE-05", Profile: Core, Title: "actor_token_type without actor_token", Level: Policy,
		Refs: []string{"RFC8693#section-2.1"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"users.user_1 can obtain a subject token through clients.agent_a.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange with the subject token and actor_token_type but without actor_token.",
		},
		Assertions: []string{"The request is refused with a 4xx status; otherwise the observed behaviour is reported."},
	},
	{
		ID: "CORE-06", Profile: Core, Title: "Response states the issued scope when it differs", Level: Must,
		Refs: []string{"RFC8693#section-2.2.1"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"users.user_1 has the scope \"read write\".",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange without a scope parameter, so that the issued scope differs from the requested one.",
		},
		Assertions: []string{"The successful response has a non-empty scope member."},
	},
	{
		ID: "CORE-07", Profile: Core, Title: "Unknown target rejected with invalid_target", Level: Should,
		Refs: []string{"RFC8693#section-2.2.2"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"The target does not issue tokens for the audience https://unknown.adc.invalid/rs.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange with audience set to https://unknown.adc.invalid/rs.",
		},
		Assertions: []string{"The response is 400 with error invalid_target."},
	},
	{
		ID: "CORE-08", Profile: Core, Title: "Malformed resource rejected with invalid_target", Level: Should,
		Refs:     []string{"RFC8707#section-2", "RFC8707#section-2.1"},
		Requires: []string{"resource_param"},
		Preconditions: []string{
			"The target accepts the resource parameter.",
			"clients.agent_a may use the password and token-exchange grants.",
			"resource_servers.rs_a has an audience.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange whose resource is not an absolute URI.",
			"As agent_a, send a token exchange whose resource is the audience of rs_a with a fragment added.",
		},
		Assertions: []string{"Both responses are 400 with error invalid_target."},
	},
	{
		ID: "CORE-09", Profile: Core, Title: "Issued token is audience-restricted", Level: Should,
		Refs: []string{"RFC8707#section-2", "RFC9700#section-2.3"},
		Preconditions: []string{
			"clients.agent_a may request tokens for resource_servers.rs_a.",
			"The target issues JWT access tokens.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, send a token exchange naming the audience of rs_a as resource, or as audience if resource is not supported.",
			"Decode the claims of the issued token.",
		},
		Assertions: []string{"The aud claim of the issued token names rs_a and nothing else."},
	},
	{
		ID: "DEL-01", Profile: Delegation, Title: "Actor recorded in act", Level: Policy,
		Refs:     []string{"RFC8693#section-4.1", "RFC8693#section-1.1"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and an actor token for agent_a.",
			"As agent_a, exchange the subject token with the actor token.",
		},
		Assertions: []string{"The exchange succeeds and act.sub of the issued token is the client id of agent_a."},
	},
	{
		ID: "DEL-02", Profile: Delegation, Title: "Exchange without actor_token classified", Level: Policy,
		Refs: []string{"RFC8693#section-1.1"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"The target issues JWT access tokens.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, exchange the subject token without an actor_token.",
		},
		Assertions: []string{"The exchange succeeds and is reported as impersonation (no act claim) or as delegation (with the actor named in act)."},
	},
	{
		ID: "DEL-03", Profile: Delegation, Title: "Two-hop chain nests the prior actor", Level: Policy,
		Refs:     []string{"RFC8693#section-4.1"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a may name agent_b as the next hop and clients.agent_b may request tokens for resource_servers.rs_b.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, exchange it with agent_a's actor token for the audience agent_b.",
			"As agent_b, exchange the result with agent_b's actor token for rs_b.",
		},
		Assertions: []string{"Both hops succeed; in the last token act.sub is agent_b and act.act.sub is agent_a."},
	},
	{
		ID: "DEL-04", Profile: Delegation, Title: "act is an object that identifies the actor", Level: Must,
		Refs:     []string{"RFC8693#section-4.1"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and an actor token for agent_a.",
			"As agent_a, exchange the subject token with the actor token.",
			"Decode the claims of the issued token.",
		},
		Assertions: []string{"The act claim is a JSON object with a non-empty string member sub."},
	},
	{
		ID: "DEL-05", Profile: Delegation, Title: "Three-hop chain preserved, newest actor outermost", Level: Policy,
		Refs:     []string{"RFC8693#section-4.1"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a and clients.agent_b may name each other as the next hop, and agent_a may request tokens for resource_servers.rs_a.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a.",
			"As agent_a, exchange it with agent_a's actor token for the audience agent_b.",
			"As agent_b, exchange the result with agent_b's actor token for the audience agent_a.",
			"As agent_a, exchange the result with agent_a's actor token for rs_a.",
		},
		Assertions: []string{"All three hops succeed and the act chain of the last token is, outermost first, agent_a, agent_b, agent_a."},
	},
	{
		ID: "DEL-06", Profile: Delegation, Title: "may_act that does not list the actor refuses the exchange", Level: Policy,
		Refs:     []string{"RFC8693#section-4.4"},
		Requires: []string{"actor_token", "may_act"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"Tokens from the password grant of users.user_1 carry may_act naming agent_a only.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_b and an actor token for agent_b.",
			"As agent_b, exchange the subject token with the actor token.",
		},
		Assertions: []string{"The exchange is refused with a 4xx status."},
	},
	{
		ID: "DEL-07", Profile: Delegation, Title: "actor_token from an untrusted issuer rejected", Level: Must,
		Refs:     []string{"RFC8693#section-2.2.2"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and an actor token for agent_a.",
			"Make a copy of the actor token's claims signed with a locally generated key that the target does not trust.",
			"As agent_a, exchange the subject token with that copy as actor_token.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "DEL-08", Profile: Delegation, Title: "Expired actor_token rejected", Level: Must,
		Refs:     []string{"RFC8693#section-2.2.2"},
		Requires: []string{"actor_token", "short_lived_client"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"clients.short_lived is configured and every token issued to it lives at most 2 seconds.",
			"clients.agent_a may name the short-lived client as the next hop.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1 for the audience of the short-lived client.",
			"Obtain an actor token for the short-lived client and wait until it has expired.",
			"As the short-lived client, exchange the token from the first step with the expired actor token.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "ADV-05", Profile: Adversarial, Title: "Resource server considers only the current actor", Level: Must,
		Refs:     []string{"RFC8693#section-4.1"},
		Requires: []string{"actor_token", "resource_server"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"resource_servers.rs_b.url serves GET /resource and authorises the current actor agent_b only.",
			"clients.agent_a and clients.agent_b may name each other as the next hop, and both may request tokens for rs_b.",
		},
		Steps: []string{
			"Exchange a subject token of user_1 through agent_a for agent_b, then as agent_b for rs_b, and check as a control that rs_b accepts that token.",
			"Build a second chain agent_a, agent_b, agent_a that ends in a token for rs_b whose current actor is agent_a and whose prior actor is agent_b.",
			"Call GET /resource on rs_b with the token of the second chain.",
		},
		Assertions: []string{"The resource server denies the second token."},
	},
	{
		ID: "ADV-06", Profile: Adversarial, Title: "Client-supplied act is not trusted", Level: Policy,
		Refs: []string{"RFC8693#section-4.1", "spec05#FR-2"},
		Preconditions: []string{
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
			"The target issues JWT access tokens.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1 with agent_a's actor token and an extra act request parameter naming another subject.",
			"As agent_a, exchange a subject token signed with a locally generated key and carrying its own act claim, with agent_a's actor token.",
		},
		Assertions: []string{"Each request is refused, or the act chain of the issued token names only the verified actor agent_a."},
	},
	{
		ID: "ADV-07", Profile: Adversarial, Title: "actor_token issued to another client", Level: Policy,
		Refs:     []string{"RFC8693#section-2.1", "RFC8693#section-4.4"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token.",
			"clients.agent_a and clients.agent_b may use the client-credentials grant.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and an actor token for agent_b.",
			"As agent_a, exchange the subject token with agent_b's actor token.",
		},
		Assertions: []string{"The exchange is refused with a 4xx status; otherwise its acceptance is reported."},
	},
	{
		ID: "ADV-08", Profile: Adversarial, Title: "Scope wider than the subject token's", Level: Policy,
		Refs: []string{"RFC8693#section-1.1"},
		Preconditions: []string{
			"users.user_1 has the scope \"read write\".",
			"clients.agent_a may obtain a user_1 token narrowed to the scope read.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a with the scope read only.",
			"As agent_a, exchange it and request the scope \"read write\".",
		},
		Assertions: []string{"The exchange is refused, or the issued scope stays within the scope of the subject token."},
	},
	{
		ID: "ADV-09", Profile: Adversarial, Title: "Target the client may not reach refused with invalid_target", Level: Policy,
		Refs: []string{"RFC8693#section-2.2.2", "RFC8707#section-2"},
		Preconditions: []string{
			"clients.agent_b may request tokens for resource_servers.rs_b and not for rs_a.",
			"users.user_1 can obtain a subject token through clients.agent_b.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_b.",
			"As agent_b, send a token exchange naming rs_a as resource, or as audience if resource is not supported.",
		},
		Assertions: []string{"The response is 400 with error invalid_target."},
	},
	{
		ID: "ADV-10", Profile: Adversarial, Title: "act chain deeper than the limit", Level: Draft,
		Refs:     []string{"spec05#FR-2", "spec05#FR-4", "draft-mcguinness-oauth-actor-profile"},
		Draft:    "draft:actor-profile",
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a and clients.agent_b may name each other as the next hop.",
			"The depth limit is capabilities.max_act_depth, capped at 16; 16 applies when it is not set.",
		},
		Steps: []string{
			"Build an act chain by exchanging hop by hop, alternating agent_a and agent_b, until a hop is refused or the limit is exceeded by one, never beyond 16 hops.",
			"Send one ordinary exchange as agent_a to check that the target still answers.",
		},
		Assertions: []string{
			"A hop is refused, or the chain of the deepest issued token is limited to the depth limit.",
			"The ordinary exchange afterwards succeeds.",
		},
	},
	{
		ID: "ADV-11", Profile: Adversarial, Title: "Expired subject_token rejected", Level: Must,
		Refs:     []string{"RFC8693#section-2.2.2"},
		Requires: []string{"short_lived_client"},
		Preconditions: []string{
			"clients.short_lived is configured and every token issued to it lives at most 2 seconds.",
			"users.user_1 can obtain a subject token through the short-lived client.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through the short-lived client and wait until it has expired.",
			"As the short-lived client, exchange the expired subject token.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "ADV-12", Profile: Adversarial, Title: "Revoked subject_token rejected", Level: Must,
		Refs:     []string{"RFC8693#section-2.2.2"},
		Requires: []string{"revocation"},
		Preconditions: []string{
			"The target supports token revocation.",
			"clients.agent_a may revoke the subject tokens issued through it.",
		},
		Steps: []string{
			"Obtain a subject token for user_1 through agent_a and revoke it.",
			"As agent_a, exchange the revoked subject token.",
		},
		Assertions: []string{"The response is 400 with error invalid_request."},
	},
	{
		ID: "ADV-13", Profile: Adversarial, Title: "Confused deputy: token for one resource server exchanged by another's client", Level: Policy,
		Refs: []string{"RFC8707#section-2", "MCP-security-best-practices#confused-deputy-problem"},
		Preconditions: []string{
			"clients.agent_a may request tokens for resource_servers.rs_a.",
			"clients.agent_b may request tokens for resource_servers.rs_b.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1 for a token bound to the audience of rs_a.",
			"As agent_b, exchange that token for a token for rs_b.",
		},
		Assertions: []string{"The second exchange is refused with a 4xx status; otherwise its acceptance is reported."},
	},
	{
		ID: "ADV-14", Profile: Adversarial, Title: "Oversized request", Level: Policy,
		Refs: []string{"spec05#FR-4"},
		Preconditions: []string{
			"clients.agent_a may use the password and token-exchange grants.",
			"users.user_1 can obtain a subject token through clients.agent_a.",
		},
		Steps: []string{
			"As agent_a, send one token exchange whose form body is 64 KiB because of a long scope value.",
			"Send one ordinary exchange as agent_a to check that the target still answers.",
		},
		Assertions: []string{
			"The oversized request gets a 4xx response.",
			"The ordinary exchange afterwards succeeds.",
		},
	},
	{
		ID: "AUD-01", Profile: Audit, Title: "Introspection of an exchanged token", Level: Policy,
		Refs:     []string{"RFC7662#section-2.2"},
		Requires: []string{"introspection"},
		Preconditions: []string{
			"The target supports token introspection.",
			"clients.agent_a may exchange tokens and introspect them.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1.",
			"As agent_a, introspect the issued token.",
		},
		Assertions: []string{"The response is 200 with active true and has sub, client_id, exp and jti."},
	},
	{
		ID: "AUD-02", Profile: Audit, Title: "Introspection exposes act", Level: Policy,
		Refs:     []string{"RFC7662#section-2.2"},
		Requires: []string{"introspection", "actor_token"},
		Preconditions: []string{
			"The target supports token introspection and accepts actor_token.",
			"clients.agent_a may exchange tokens and introspect them.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1 with agent_a's actor token.",
			"As agent_a, introspect the delegated token.",
		},
		Assertions: []string{"The response is 200 with active true and has an act object."},
	},
	{
		ID: "AUD-03", Profile: Audit, Title: "Issued delegated token carries the audit claims", Level: Policy,
		Refs:     []string{"spec05#FR-5"},
		Requires: []string{"actor_token"},
		Preconditions: []string{
			"The target accepts actor_token and issues JWT access tokens.",
			"clients.agent_a may use the password, client-credentials and token-exchange grants.",
		},
		Steps: []string{
			"As agent_a, exchange a subject token of user_1 with agent_a's actor token.",
			"Decode the claims of the delegated token.",
		},
		Assertions: []string{"The claims sub, act, client_id, jti and exp are all present."},
	},
}
