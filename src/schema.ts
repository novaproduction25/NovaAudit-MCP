import { z } from "zod";

export const auditUrlInputSchema = z.object({
  url: z
    .string()
    .trim()
    .min(1)
    .max(2_048)
    .url()
    .refine((value) => {
      const url = new URL(value);
      if (url.protocol !== "http:" && url.protocol !== "https:") return false;
      if (url.username || url.password) return false;
      const expectedPort = url.protocol === "https:" ? "443" : "80";
      return !url.port || url.port === expectedPort;
    }, "Provide a public HTTP or HTTPS URL using the standard port and no embedded credentials."),
});
