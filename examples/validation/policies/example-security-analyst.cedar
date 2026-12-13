permit (
  principal,
  action,
  resource
)
when {
  principal == Principal::"security-analyst-agent" &&
  context.purpose == "incident-response"
};

forbid (
  principal,
  action,
  resource
)
when {
  principal == Principal::"security-analyst-agent" &&
  context.action_name == "tool_call:delete_log"
};
