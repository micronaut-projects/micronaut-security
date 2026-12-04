package io.micronaut.security.authentication

import io.micronaut.context.annotation.Property
import io.micronaut.context.annotation.Requires
import io.micronaut.core.async.propagation.KotlinCoroutinePropagation
import io.micronaut.core.propagation.PropagatedContext
import io.micronaut.security.annotation.RunAs
import io.micronaut.security.context.SecurityContextHolder
import io.micronaut.security.context.ServerRequestContextSecurityContextSupplier
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Inject
import jakarta.inject.Singleton
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.function.Supplier
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext

@Property(name = "spec.name", value = "RunAsSuspendTest")
@MicronautTest(startApplication = false)
internal class RunAsSuspendTest {

    @Inject
    lateinit var service: SuspendingHrService

    @Inject
    lateinit var namedService: NamedSuspendingHrService

    @Test
    fun callerSeesItsOwnRolesAfterTheSuspendCallUnderRunBlocking() {
        val observation = asEmployee { bounded { callService() } }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun callerSeesItsOwnRolesAfterTheSuspendCallOnTheUnconfinedDispatcher() {
        val observation = asEmployee { bounded(Dispatchers.Unconfined) { callService() } }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun callerSeesItsOwnRolesAfterTheSuspendCallOnTheDefaultDispatcher() {
        val observation = asEmployee {
            val caller = KotlinCoroutinePropagation.addPropagatedContext(Dispatchers.Default, PropagatedContext.get())
            bounded(caller) { callService() }
        }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun callerWithoutContextSeesNoAuthenticationAfterTheSuspendCall() {
        assertTrue(PropagatedContext.find().isEmpty, "the test thread must not have a propagated context")
        val observation = bounded(Dispatchers.Unconfined) {
            val body = namedService.hasHrRole()
            Observation(body, currentName(), currentHasHrRole())
        }
        assertNoAuthenticationAfterTheCall(observation)
    }

    @Test
    fun callerWithoutContextOnTheDefaultDispatcherSeesNoAuthenticationAfterTheSuspendCall() {
        assertTrue(PropagatedContext.find().isEmpty, "the test thread must not have a propagated context")
        val observation = bounded(Dispatchers.Default) {
            val body = namedService.hasHrRole()
            Observation(body, currentName(), currentHasHrRole())
        }
        assertNoAuthenticationAfterTheCall(observation)
    }

    @Test
    fun suspendFunctionReturningWithoutSuspendingLeavesTheCallerUnchanged() {
        val observation = asEmployee {
            bounded {
                val body = service.hasHrRoleWithoutSuspending()
                Observation(body, currentName(), currentHasHrRole())
            }
        }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun suspendFunctionBodyKeepsTheRunAsAuthenticationOnAnotherDispatcher() {
        val observation = asEmployee { bounded { Observation(service.hasHrRoleOnIo(), currentName(), currentHasHrRole()) } }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun cancellationWhileSuspendedRunsTheBodyCleanupAsRunAsAndTheJoinerAsTheCaller() {
        val events = CopyOnWriteArrayList<String>()
        val observation = asEmployee {
            bounded {
                val started = CompletableDeferred<Unit>()
                val job = launch { service.awaitCancellation(started, events) }
                started.await()
                job.cancelAndJoin()
                Observation(true, currentName(), currentHasHrRole())
            }
        }
        assertEquals(listOf("finally:$EMPLOYEE:true"), events)
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun callerSeesItsOwnRolesWhenTheSuspendFunctionThrows() {
        val observation = asEmployee {
            bounded {
                try {
                    service.fail()
                    Observation(false, "unexpected", true)
                } catch (e: IllegalStateException) {
                    Observation(e.message == "expected", currentName(), currentHasHrRole())
                }
            }
        }
        assertBodyRunAsAndCallerRestored(observation)
    }

    @Test
    fun flowReturnedByASuspendFunctionRunsAsTheCollector() {
        val names = asEmployee { bounded { service.names().toList() } }
        assertEquals(listOf(EMPLOYEE), names)
    }

    private fun <T> bounded(context: CoroutineContext = EmptyCoroutineContext, block: suspend CoroutineScope.() -> T): T =
        runBlocking(context) { withTimeout(10_000) { block() } }

    private fun assertNoAuthenticationAfterTheCall(observation: Observation) {
        assertTrue(observation.body, "the suspend function body runs as the run-as authentication")
        assertNull(observation.callerName, "a caller without a context must not see an authentication")
        assertFalse(observation.callerHasHrRole)
    }

    private suspend fun callService(): Observation {
        val body = service.hasHrRole()
        return Observation(body, currentName(), currentHasHrRole())
    }

    private fun assertBodyRunAsAndCallerRestored(observation: Observation) {
        assertTrue(observation.body, "the suspend function body runs as the run-as authentication before and after it suspends")
        assertEquals(EMPLOYEE, observation.callerName)
        assertEquals(false, observation.callerHasHrRole, "the caller continuation must not hold the run-as role")
    }

    private fun <T : Any> asEmployee(block: () -> T): T {
        val employee = ServerRequestContextSecurityContextSupplier.withAuthentication(
            Authentication.build(EMPLOYEE, listOf("ROLE_EMPLOYEE"))
        )
        return employee.propagate(Supplier { block() })
    }

    internal data class Observation(val body: Boolean, val callerName: String?, val callerHasHrRole: Boolean)

    @RunAs(roles = [ROLE_HR])
    @Requires(property = "spec.name", value = "RunAsSuspendTest")
    @Singleton
    open class SuspendingHrService {
        open suspend fun hasHrRole(): Boolean {
            val beforeSuspending = currentHasHrRole()
            delay(20)
            return beforeSuspending && currentHasHrRole()
        }

        open suspend fun hasHrRoleWithoutSuspending(): Boolean = currentHasHrRole()

        open suspend fun names(): Flow<String?> {
            delay(1)
            return flow { emit(currentName()) }
        }

        open suspend fun hasHrRoleOnIo(): Boolean {
            val onIo = withContext(Dispatchers.IO) { currentHasHrRole() }
            return onIo && currentHasHrRole()
        }

        open suspend fun awaitCancellation(started: CompletableDeferred<Unit>, events: MutableList<String>) {
            try {
                started.complete(Unit)
                kotlinx.coroutines.awaitCancellation()
            } finally {
                events.add("finally:${currentName()}:${currentHasHrRole()}")
            }
        }

        open suspend fun fail(): Boolean {
            if (currentHasHrRole()) {
                throw IllegalStateException("expected")
            }
            return false
        }
    }

    @RunAs(name = "system", roles = [ROLE_HR])
    @Requires(property = "spec.name", value = "RunAsSuspendTest")
    @Singleton
    open class NamedSuspendingHrService {
        open suspend fun hasHrRole(): Boolean {
            val beforeSuspending = currentHasHrRole()
            delay(20)
            return beforeSuspending && currentHasHrRole()
        }
    }

    companion object {
        const val EMPLOYEE = "employee"
        const val ROLE_HR = "ROLE_HR"

        fun currentName(): String? = SecurityContextHolder.getSecurityContext().authentication?.name

        fun currentHasHrRole(): Boolean =
            SecurityContextHolder.getSecurityContext().authentication?.roles?.contains(ROLE_HR) ?: false
    }
}
