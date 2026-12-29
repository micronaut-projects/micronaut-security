import { Property, Requires } from "java:io.micronaut.context.annotation";
import { OneObject } from "java:io.micronaut.context.typescript";
import { HttpRequest } from "java:io.micronaut.http";
import { EmbeddedServer } from "java:io.micronaut.runtime.server";
import { Secured } from "java:io.micronaut.security.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { SecurityRule } from "java:io.micronaut.security.rules";
import { TokenGenerator } from "java:io.micronaut.security.token.generator";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { WebSocketBroadcaster, WebSocketClient, WebSocketSession } from "java:io.micronaut.websocket";
import { ClientWebSocket, OnMessage, OnOpen, ServerWebSocket } from "java:io.micronaut.websocket.annotation";
import { Inject } from "java:jakarta.inject";
import { AutoCloseable } from "java:java.lang";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@Requires({ property: "spec.name", value: "AuthenticationWebSocketStateBinderSpec" })
@Secured(SecurityRule.IS_AUTHENTICATED)
@ServerWebSocket("/auth-echo")
export class AuthenticationEchoServerWebSocket {

    constructor(private readonly broadcaster: WebSocketBroadcaster) {
    }

//tag::onOpen[]
    @OnOpen
    onOpen(session: WebSocketSession, authentication: Authentication): void {
        this.broadcaster.broadcastSync("joined! " + authentication.getName(), this.isValid(session));
    }
//end::onOpen[]

    @OnMessage
    onMessage(message: string, session: WebSocketSession, authentication: Authentication): void {
        this.broadcaster.broadcastSync("I received a message from " + authentication.getName(), this.isValid(session));
    }

    private isValid(session: WebSocketSession): (s: WebSocketSession) => boolean {
        return s => s === session;
    }
}

@Requires({ property: "spec.name", value: "AuthenticationWebSocketStateBinderSpec" })
@ClientWebSocket("/auth-echo")
@OneObject
export abstract class AuthenticationEchoClientWebSocket implements AutoCloseable {

    private readonly replies: string[] = [];

    @OnMessage
    onMessage(message: string): void {
        this.replies.push(message);
    }

    receivedMessages(): string[] {
        return this.replies;
    }

    abstract send(message: string): void;

    abstract close(): void;
}

@MicronautTest
@Property({ name: "spec.name", value: "AuthenticationWebSocketStateBinderSpec" })
@Property({ name: "micronaut.security.token.jwt.signatures.secret.generator.secret", value: "pleaseChangeThisSecretForANewOne" })
export class AuthenticationWebSocketStateBinderSpec {

    @Inject
    private tokenGenerator!: TokenGenerator;

    @Inject
    private wsClient!: WebSocketClient;

    @Inject
    private server!: EmbeddedServer;

    @Test
    async authenticationCanBeInjectedIntoWebsocketOnOpen(): Promise<void> {
        const token = this.tokenGenerator.generateToken(Authentication.build("john"), 3600).get();
        const request = HttpRequest.GET(`http://localhost:${this.server.getPort()}/auth-echo`).bearerAuth(token);

        for await (const client of this.wsClient.connect(AuthenticationEchoClientWebSocket, request)) {
            await this.received(client, "joined! john");
            client.send("hello");
            await this.received(client, "joined! john,I received a message from john");
            client.close();
            return;
        }
        Assertions.fail("not connected");
    }

    private async received(client: AuthenticationEchoClientWebSocket, expected: string): Promise<void> {
        for (let i = 0; i < 50 && client.receivedMessages().join() !== expected; i++) {
            await new Promise(resolve => setTimeout(resolve, 100));
        }
        Assertions.assertEquals(expected, client.receivedMessages().join());
    }
}
