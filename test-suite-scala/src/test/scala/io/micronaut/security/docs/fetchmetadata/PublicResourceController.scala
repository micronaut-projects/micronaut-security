package io.micronaut.security.docs.fetchmetadata

import io.micronaut.context.annotation.Requires
import io.micronaut.http.MediaType
import io.micronaut.http.annotation.{Controller, Get}
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule

@Requires(property = "spec.name", value = "PublicResourceFetchMetadataRuleTest")
@Secured(Array(SecurityRule.IS_ANONYMOUS))
@Controller
class PublicResourceController:

  @Get(uri = "/favicon.ico", produces = Array(MediaType.TEXT_PLAIN))
  def favicon(): String = "icon"

  @Get(uri = "/account", produces = Array(MediaType.TEXT_PLAIN))
  def account(): String = "account"
