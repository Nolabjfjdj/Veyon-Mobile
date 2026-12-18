import { DurableObject } from "cloudflare:workers";

export interface Env {
  DEVICE_RELAY: DurableObjectNamespace<DeviceRelay>;
}

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        status: "ok",
        service: "Veyon-Mobile Cloud",
        stage: "scaffold",
        remoteControlEnabled: false
      });
    }

    return Response.json(
      {
        error: "not_found",
        message: "This Veyon-Mobile endpoint is not available yet."
      },
      { status: 404 }
    );
  }
};

export class DeviceRelay extends DurableObject<Env> {
  async fetch(): Promise<Response> {
    return Response.json(
      {
        error: "relay_not_enabled",
        message: "The authenticated relay has not been implemented."
      },
      { status: 503 }
    );
  }
}
