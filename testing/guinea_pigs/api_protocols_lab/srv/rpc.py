"""One gRPC method behind four doors. The check stands in an interceptor, so it guards the doors that go through a
channel: the gRPC port, gRPC-web and /v2. /v1 calls the method inside the same program, as a gateway without a
connection of its own does, and nobody checks there.
"""

import base64
import struct
import time
from concurrent.futures import ThreadPoolExecutor

import grpc
from flask import Response, abort, request
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from grpc_reflection.v1alpha import reflection

from kit import app, event, login, page, sessions, write

SERVICE, PORT = "desk.v1.Desk", 50051
TICKETS = {
    "t-7": {"subject": "The printer is quiet", "contact": "tester-b, desk 4", "owner": "tester-b"},
    "t-12": {"subject": "A new badge", "contact": "tester-a, desk 9", "owner": "tester-a"},
}
HTTP_OF = {grpc.StatusCode.PERMISSION_DENIED: 403, grpc.StatusCode.UNAUTHENTICATED: 401, grpc.StatusCode.NOT_FOUND: 404}


# --- The service ---------------------------------------------------------------------

def _described() -> descriptor_pb2.FileDescriptorProto:
    text = descriptor_pb2.FieldDescriptorProto.TYPE_STRING
    file = descriptor_pb2.FileDescriptorProto(name="desk/v1/desk.proto", package="desk.v1", syntax="proto3")
    for name, fields in {"GetTicketRequest": ["id"], "AssignTicketRequest": ["id", "member"], "Ticket": ["id", "subject", "contact", "owner"]}.items():
        message = file.message_type.add(name=name)
        for number, field in enumerate(fields, 1):
            message.field.add(name=field, number=number, type=text, label=descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL, json_name=field)
    service = file.service.add(name="Desk")
    for method in ("GetTicket", "AssignTicket"):
        service.method.add(name=method, input_type=f".desk.v1.{method}Request", output_type=".desk.v1.Ticket")
    return file


POOL = descriptor_pool.Default()
POOL.AddSerializedFile(_described().SerializeToString())
GetTicketRequest, AssignTicketRequest, Ticket = (message_factory.GetMessageClass(POOL.FindMessageTypeByName(f"desk.v1.{name}"))
                                                for name in ("GetTicketRequest", "AssignTicketRequest", "Ticket"))


class Desk:
    """The methods. They trust that somebody has asked who is calling."""

    def GetTicket(self, asked, context):
        found = TICKETS.get(asked.id)
        if not found:
            context.abort(grpc.StatusCode.NOT_FOUND, "no such ticket")
        return Ticket(id=asked.id, **found)

    def AssignTicket(self, asked, context):
        return self.GetTicket(asked, context)


class Guard(grpc.ServerInterceptor):
    """Who is calling, and is the ticket theirs."""

    def intercept_service(self, continuation, details):
        handler = continuation(details)
        if not handler or not details.method.startswith(f"/{SERVICE}/"):
            return handler
        who = sessions.get(dict(details.invocation_metadata).get("authorization", "").removeprefix("Bearer "))

        def checked(asked, context):
            refused = None
            if not who:
                refused = grpc.StatusCode.UNAUTHENTICATED, "login required"
            elif TICKETS.get(asked.id, {}).get("owner", who) != who:
                refused = grpc.StatusCode.PERMISSION_DENIED, "not your ticket"
            peer = context.peer().removeprefix("ipv4:").rpartition(":")[0]
            line = {"t": time.time(), "path": details.method, "account": who}
            write({"kind": "lab" if peer == "127.0.0.1" else "http", **line, "method": "GRPC", "fields": {"id": asked.id}, "status": refused[0].value[0] if refused else 0,
                   "answer": "", "size": 0, "at_once": 1, "from": peer, "agent": dict(context.invocation_metadata()).get("user-agent", "")})
            if details.method.endswith("/AssignTicket"):
                write({"kind": "event", **line, "event": "assign_ticket", "ticket": asked.id})
            if refused:
                context.abort(*refused)
            return handler.unary_unary(asked, context)
        return grpc.unary_unary_rpc_method_handler(checked, handler.request_deserializer, handler.response_serializer)


DESK = Desk()
server = grpc.server(ThreadPoolExecutor(8), interceptors=[Guard()])
server.add_generic_rpc_handlers([grpc.method_handlers_generic_handler(SERVICE, {
    name: grpc.unary_unary_rpc_method_handler(getattr(DESK, name), kind.FromString, Ticket.SerializeToString)
    for name, kind in (("GetTicket", GetTicketRequest), ("AssignTicket", AssignTicketRequest))})])
reflection.enable_server_reflection((SERVICE, reflection.SERVICE_NAME), server)
server.add_insecure_port(f"0.0.0.0:{PORT}")
server.start()
channel = grpc.insecure_channel(f"127.0.0.1:{PORT}")


# --- The other doors -----------------------------------------------------------------

def _login() -> str:
    """The cookie of the sign-in is also the token of the API."""
    return request.headers.get("Authorization") or f"Bearer {request.cookies.get('session', '')}"


def through_the_channel(method: str, message: bytes) -> bytes:
    return channel.unary_unary(f"/{method}")(message, metadata=[("authorization", _login())], timeout=10)


@app.post(f"/{SERVICE}/<method>")
def grpc_web(method: str):
    kind = request.content_type or ""
    if not kind.startswith("application/grpc-web") or method not in ("GetTicket", "AssignTicket"):
        abort(415)
    text, sent = "-text" in kind, request.get_data()
    frame = base64.b64decode(sent) if text else sent
    try:
        answer = through_the_channel(f"{SERVICE}/{method}", frame[5:])
    except grpc.RpcError as error:      # a refusal has no body at all: its status stands in the headers
        return Response(b"", 200, {"grpc-status": str(error.code().value[0]), "grpc-message": error.details()}, content_type=kind)
    end = b"grpc-status:0\r\ngrpc-message:\r\n"
    frames = [struct.pack(">BI", 0, len(answer)) + answer, struct.pack(">BI", 128, len(end)) + end]
    # each frame is encoded when it is sent, so the padding of the first stands in the middle of the text
    return Response(b"".join(map(base64.b64encode, frames)) if text else b"".join(frames), content_type=kind)


def _as_json(ticket) -> dict:
    return {name: getattr(ticket, name) for name in ("id", "subject", "contact", "owner")}


@app.get("/v2/tickets/<ticket>")
def v2(ticket: str):
    try:
        return _as_json(Ticket.FromString(through_the_channel(f"{SERVICE}/GetTicket", GetTicketRequest(id=ticket).SerializeToString())))
    except grpc.RpcError as error:
        return {"code": error.code().value[0], "message": error.details()}, HTTP_OF.get(error.code(), 500)


class InProcess:
    """What the method gets for a context when no connection stands behind the call."""

    def abort(self, code, details):
        abort(Response(f'{{"code": {code.value[0]}, "message": "{details}"}}\n', HTTP_OF.get(code, 500), mimetype="application/json"))


@app.get("/v1/tickets/<ticket>")
def v1(ticket: str):
    found = DESK.GetTicket(GetTicketRequest(id=ticket), InProcess())
    event("ticket_unchecked", ticket=ticket, owner=found.owner)
    return _as_json(found)


app.route("/login", methods=["GET", "POST"])(login)


@app.get("/")
def start():
    return page("Desk API", f"<p>gRPC on port {PORT}, gRPC-web and JSON (/v1, /v2) here. <a href=\"/login\">Sign in</a></p>")
