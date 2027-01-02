// The API description served at /openapi.json.
function call(summary, name, example, reply, bearer = false) {
  return {
    post: {
      summary,
      ...(bearer ? { security: [{ key: [] }] } : {}),
      requestBody: {
        required: true,
        content: {
          "application/json": {
            schema: { type: "object", required: [name], properties: { [name]: { type: "string", example } } },
            example: { [name]: example },
          },
        },
      },
      responses: { 200: { description: reply, content: { "application/json": { schema: { type: "object" } } } } },
    },
  };
}

module.exports = {
  openapi: "3.0.3",
  info: { title: "Skiffpost API", version: "2.6.0" },
  servers: [{ url: "/" }],
  components: { securitySchemes: { key: { type: "http", scheme: "bearer" } } },
  paths: {
    "/api/v1/depots/search": call("Depots in a town", "city", "Norvik", "The depots"),
    "/api/v1/carriers/search": call("Carriers in a town", "city", "Norvik", "The carriers"),
    "/api/v1/shipments/query": call("One of your shipments", "reference", "SP-10442", "The shipment", true),
    "/api/v1/returns/query": call("One of your returns", "reference", "RT-2210", "The return", true),
    "/api/v1/endpoints/try": call("Send a sample event to your endpoint", "target", "http://hooks.skiffpost.test/status", "What your endpoint answered"),
    "/api/v1/routes/lookup": call("Show the stops of a route", "target", "NVK-OST", "The stops"),
  },
};
