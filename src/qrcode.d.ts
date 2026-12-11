declare module "qrcode" {
  export function toDataURL(
    text: string,
    opts?: { margin?: number; width?: number; errorCorrectionLevel?: "L" | "M" | "Q" | "H" },
  ): Promise<string>;
  const qrcode: {
    toDataURL: typeof toDataURL;
  };
  export default qrcode;
}
