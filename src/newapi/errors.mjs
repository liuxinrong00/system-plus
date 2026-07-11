const SAFE_OUTCOMES = new Set(["FAILED_SAFE", "OUTCOME_UNKNOWN"]);

export const NEWAPI_OUTCOMES = Object.freeze({
  FAILED_SAFE: "FAILED_SAFE",
  OUTCOME_UNKNOWN: "OUTCOME_UNKNOWN",
});

/**
 * Base class for all safe NewAPI adapter failures.
 *
 * The class intentionally has no raw-body, URL, request-header, or cause fields.
 */
export class NewApiError extends Error {
  /**
   * @param {string} message
   * @param {{
   *   code: string,
   *   status?: number | null,
   *   retryAfterMs?: number | null,
   *   requestBytesSent?: boolean,
   *   outcome?: "FAILED_SAFE" | "OUTCOME_UNKNOWN",
   *   capability?: string | null,
   * }} options
   */
  constructor(message, options) {
    super(message);
    this.name = new.target.name;
    this.code = options.code;
    this.status = Number.isInteger(options.status) ? options.status : null;
    this.retryAfterMs = Number.isInteger(options.retryAfterMs)
      ? options.retryAfterMs
      : null;
    this.requestBytesSent = options.requestBytesSent === true;
    this.outcome = SAFE_OUTCOMES.has(options.outcome)
      ? options.outcome
      : NEWAPI_OUTCOMES.FAILED_SAFE;
    this.capability = typeof options.capability === "string"
      ? options.capability
      : null;
  }

  toJSON() {
    return {
      name: this.name,
      code: this.code,
      status: this.status,
      retryAfterMs: this.retryAfterMs,
      requestBytesSent: this.requestBytesSent,
      outcome: this.outcome,
      capability: this.capability,
      message: this.message,
    };
  }
}

export class NewApiAuthError extends NewApiError {
  constructor(options = {}) {
    super("NewAPI rejected the configured administrator identity", {
      ...options,
      code: "NEWAPI_AUTH",
      outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
    });
  }
}

export class NewApiRateLimitError extends NewApiError {
  constructor(options = {}) {
    super("NewAPI rate limited the operation", {
      ...options,
      code: "NEWAPI_RATE_LIMIT",
      outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
    });
  }
}

export class NewApiUnavailableError extends NewApiError {
  constructor(options = {}) {
    super("NewAPI is unavailable", {
      ...options,
      code: "NEWAPI_UNAVAILABLE",
    });
  }
}

export class NewApiIncompatibleError extends NewApiError {
  constructor(options = {}) {
    super("NewAPI returned an incompatible response", {
      ...options,
      code: "NEWAPI_INCOMPATIBLE",
    });
  }
}

export class NewApiChannelError extends NewApiError {
  constructor(options = {}) {
    super("The NewAPI channel operation failed", {
      ...options,
      code: "NEWAPI_CHANNEL_FAILURE",
    });
  }
}

export class NewApiLowBalanceError extends NewApiError {
  constructor(options = {}) {
    super("The NewAPI channel balance is below the configured boundary", {
      ...options,
      code: "NEWAPI_LOW_BALANCE",
      outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
    });
  }
}

export class NewApiDriftError extends NewApiError {
  constructor(options = {}) {
    super("The NewAPI target no longer matches its capability profile", {
      ...options,
      code: "NEWAPI_DRIFT",
    });
  }
}

export class NewApiDestinationError extends NewApiError {
  constructor(options = {}) {
    super("The configured NewAPI destination is not permitted", {
      ...options,
      code: "NEWAPI_DESTINATION_DENIED",
      requestBytesSent: false,
      outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
    });
  }
}

export class NewApiTimeoutError extends NewApiUnavailableError {
  constructor(options = {}) {
    super(options);
    this.name = new.target.name;
    this.code = "NEWAPI_TIMEOUT";
    this.message = "The NewAPI operation exceeded its time limit";
  }
}

export class NewApiResponseLimitError extends NewApiIncompatibleError {
  constructor(options = {}) {
    super(options);
    this.name = new.target.name;
    this.code = "NEWAPI_RESPONSE_LIMIT";
    this.message = "The NewAPI response exceeded a configured safety limit";
  }
}

export class NewApiProfileError extends NewApiIncompatibleError {
  constructor(options = {}) {
    super(options);
    this.name = new.target.name;
    this.code = "NEWAPI_PROFILE_INVALID";
    this.message = "The NewAPI capability profile is invalid";
    this.requestBytesSent = false;
    this.outcome = NEWAPI_OUTCOMES.FAILED_SAFE;
  }
}

/**
 * Conservatively classifies an unconcluded mutation after transport dispatch.
 *
 * @param {{ mutation: boolean, requestBytesSent: boolean }} state
 * @returns {"FAILED_SAFE" | "OUTCOME_UNKNOWN"}
 */
export function classifyDispatchOutcome(state) {
  return state.mutation && state.requestBytesSent
    ? NEWAPI_OUTCOMES.OUTCOME_UNKNOWN
    : NEWAPI_OUTCOMES.FAILED_SAFE;
}
