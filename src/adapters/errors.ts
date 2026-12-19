/** A non-2xx answer from the Salesforce token endpoint. */
export class SalesforceAuthError extends Error {
  constructor(
    readonly status: number,
    readonly error: string,
    readonly description: string,
  ) {
    super(`${error}: ${description} (HTTP ${status})`);
    this.name = 'SalesforceAuthError';
  }

  /** The exact body Salesforce documents for a blocked username-password flow. */
  get isUsernamePasswordRetired(): boolean {
    return this.error === 'invalid_grant' && this.description === 'authentication failure';
  }
}

export async function readTokenError(res: Response): Promise<SalesforceAuthError> {
  const text = await res.text();
  try {
    const j = JSON.parse(text) as { error?: string; error_description?: string };
    return new SalesforceAuthError(res.status, j.error ?? 'unknown_error', j.error_description ?? text);
  } catch {
    return new SalesforceAuthError(res.status, 'unknown_error', text.slice(0, 300));
  }
}
