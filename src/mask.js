export function maskName(name) {
  const parts = String(name || "").trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "Destinatário";
  return parts
    .map((part) => part[0].toUpperCase() + ".")
    .join(" ");
}

export function maskEmail(email) {
  const value = String(email || "");
  const [user, domain] = value.split("@");
  if (!user || !domain) return "e-mail oculto";
  const visible = user.slice(0, 1);
  return `${visible}***@${domain.replace(/^[^.]+/, "***")}`;
}

export function maskPhone(phone) {
  const digits = String(phone || "").replace(/\D/g, "");
  if (digits.length < 4) return phone ? "telefone oculto" : "";
  return `***${digits.slice(-2)}`;
}
