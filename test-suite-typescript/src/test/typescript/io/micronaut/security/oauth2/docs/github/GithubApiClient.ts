//tag::clazz[]
import { Get, Header } from "java:io.micronaut.http.annotation";
import { Client } from "java:io.micronaut.http.client.annotation";
import { provided } from "micronaut";
import { GithubUser } from "./GithubUser";

@Header({ name: "User-Agent", value: "Micronaut" })
@Client("https://api.github.com")
export abstract class GithubApiClient {

    @Get("/user")
    getUser(@Header("Authorization") authorization: string): Promise<GithubUser> {
        return provided();
    }
}
//end::clazz[]
