// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Andrew Newton

// The envelope over a WebSocket (SPEC §8.3). One socket for everything after login: the first
// frame is `Auth` with the session's token, requests are numbered and answered under their
// number, and pushes (state, leases, counters, events, lines of the log) arrive under number 0. The router acknowledges
// `Auth`, `Subscribe` and `Unsubscribe` with an empty reply.

import { create, fromBinary, toBinary, type MessageInitShape } from '@bufbuild/protobuf'

import { delayMs } from './backoff.js'
import { RouterError } from './errors.js'
import {
  ClientMsgSchema,
  ErrorCode,
  ServerMsgSchema,
  type LogBatch,
  type RequestSchema,
  type Response as Reply,
  type ServerMsg,
} from './gen/openfeo/v1/api_pb.js'
import type { Event } from './gen/openfeo/v1/events_pb.js'
import type { Counters, Leases, State, Traffic } from './gen/openfeo/v1/state_pb.js'
import type { Timers, WebSocketLike } from './options.js'
import type { TokenStore } from './token-store.js'

/** Where the socket stands. */
export type Connection = 'idle' | 'connecting' | 'open' | 'reconnecting'
/** Why a session ended: this client logged out, the router no longer knew it, or it was ended from elsewhere. */
export type SessionEnd = 'logout' | 'lapsed' | 'revoked'
export type Topic = 'state' | 'leases' | 'counters' | 'events' | 'logs' | 'traffic'

export interface Subscription {
  /** Stop listening. The topic is unsubscribed when its last listener closes. */
  close(): void
}

/** What a `Request` may carry. */
export type Ask = NonNullable<MessageInitShape<typeof RequestSchema>['body']>

interface Waiting {
  resolve: (reply: Reply) => void
  reject: (error: RouterError) => void
  /** The timer of a call that does not wait for ever, cleared when the call settles. */
  deadline: unknown
}

interface EventListener {
  onPush: (event: Event) => void
  onLost: (() => void) | undefined
}

interface LogListener {
  onPush: (batch: LogBatch) => void
  onLost: (() => void) | undefined
}

export interface LinkDeps {
  /** `wss://<host>/ws`. */
  url: string
  store: TokenStore
  webSocket: (url: string) => WebSocketLike
  timers: Timers
  probeAfterMs: number
  probeTimeoutMs: number
}

/** The close code the router ends a socket with when its token is not, or is no longer, a session. */
const CLOSE_UNAUTHENTICATED = 4401

/** A listener's own fault is the listener's: it is reported, and the socket carries on. */
function report(error: unknown): void {
  const reporter = (globalThis as { reportError?: (error: unknown) => void }).reportError
  if (reporter === undefined) {
    console.error(error)
  } else {
    reporter(error)
  }
}

function deliver<T>(listeners: Iterable<(value: T) => void>, value: T): void {
  for (const listener of [...listeners]) {
    try {
      listener(value)
    } catch (error) {
      report(error)
    }
  }
}

function bytes(data: unknown): Uint8Array | null {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data)
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  }
  return null
}

/** One router's socket and everything that rides on it. */
export class Link {
  readonly #deps: LinkDeps
  #socket: WebSocketLike | null = null
  #connection: Connection = 'idle'
  /** The `Auth` frame has been acknowledged. */
  #authenticated = false
  #authId = 0
  #nextId = 1
  /** This client asked to log out: a 4401 that follows is that, not a revocation. */
  #leaving = false
  readonly #waiting = new Map<number, Waiting>()
  /** Requests made before the socket was ready, sent once `Auth` is acknowledged. */
  #held: { id: number; ask: Ask }[] = []
  readonly #state = new Set<(state: State) => void>()
  readonly #leases = new Set<(leases: Leases) => void>()
  readonly #counters = new Set<(counters: Counters) => void>()
  readonly #traffic = new Set<(traffic: Traffic) => void>()
  readonly #events = new Set<EventListener>()
  readonly #logs = new Set<LogListener>()
  #backlog = 0
  /** Events were subscribed on an earlier socket: the next subscribe is a resumption. */
  #eventsBefore = false
  /** The log was, likewise. */
  #logsBefore = false
  /** How many times in a row a socket has been lost without one authenticating. */
  #attempt = 0
  #retry: unknown = undefined
  #silence: unknown = undefined
  #probe: unknown = undefined
  /** Running while a socket has yet to open and have its `Auth` acknowledged. */
  #opening: unknown = undefined
  readonly #onConnection = new Set<(connection: Connection) => void>()
  readonly #onSessionEnd = new Set<(reason: SessionEnd) => void>()

  constructor(deps: LinkDeps) {
    this.#deps = deps
  }

  get connection(): Connection {
    return this.#connection
  }

  onConnection(listener: (connection: Connection) => void): () => void {
    this.#onConnection.add(listener)
    return () => this.#onConnection.delete(listener)
  }

  onSessionEnd(listener: (reason: SessionEnd) => void): () => void {
    this.#onSessionEnd.add(listener)
    return () => this.#onSessionEnd.delete(listener)
  }

  /**
   * Ask the router something and wait for its answer. With `withinMs`, an answer that has not
   * come by then is `UNAVAILABLE` and the socket is not believed, as after a failed probe: a
   * change of config can take away the address the socket arrived at without closing it.
   */
  request(ask: Ask, withinMs?: number): Promise<Reply> {
    try {
      this.#open()
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)))
    }
    const id = this.#nextId++
    const answer = new Promise<Reply>((resolve, reject) => {
      const deadline =
        withinMs === undefined
          ? undefined
          : this.#deps.timers.set(() => {
              if (this.#waiting.delete(id)) {
                reject(new RouterError(ErrorCode.UNAVAILABLE, 'the router did not answer'))
                this.#gone()
              }
            }, withinMs)
      this.#waiting.set(id, { resolve, reject, deadline })
    })
    if (this.#authenticated) {
      this.#send(id, { case: 'request', value: { body: ask } })
    } else {
      this.#held.push({ id, ask })
    }
    return answer
  }

  subscribeState(listener: (state: State) => void): Subscription {
    return this.#listen('state', this.#state, listener)
  }

  subscribeLeases(listener: (leases: Leases) => void): Subscription {
    return this.#listen('leases', this.#leases, listener)
  }

  subscribeCounters(listener: (counters: Counters) => void): Subscription {
    return this.#listen('counters', this.#counters, listener)
  }

  subscribeTraffic(listener: (traffic: Traffic) => void): Subscription {
    return this.#listen('traffic', this.#traffic, listener)
  }

  /** `backlog` is asked for when this listener is the topic's first. */
  subscribeEvents(onPush: (event: Event) => void, backlog: number, onLost: (() => void) | undefined): Subscription {
    if (this.#events.size === 0) {
      this.#backlog = backlog
    }
    return this.#listen('events', this.#events, { onPush, onLost })
  }

  /**
   * Every line of the log written from now on, in batches. `onLost` when lines were skipped:
   * the router says so when this reader fell behind, and a socket that was away missed what
   * was written meanwhile.
   */
  subscribeLogs(onPush: (batch: LogBatch) => void, onLost: (() => void) | undefined): Subscription {
    return this.#listen('logs', this.#logs, { onPush, onLost })
  }

  /** Tell the router, then end the session here whether or not it heard. */
  async logout(): Promise<void> {
    if (this.#deps.store.get() === null) {
      return
    }
    this.#leaving = true
    try {
      await this.request({ case: 'logout', value: {} })
    } catch {
      // A router that did not hear lets the session lapse; here it is over either way.
    }
    this.#end('logout')
  }

  /** Drop the socket and every subscription. The session and its token stay. */
  close(): void {
    this.#forget()
    this.#drop('the socket was closed')
    this.#rest()
    this.#set('idle')
  }

  #listen<L>(topic: Topic, listeners: Set<L>, listener: L): Subscription {
    this.#open()
    const first = listeners.size === 0
    listeners.add(listener)
    if (first && this.#authenticated) {
      this.#subscribe(topic)
    }
    return {
      close: () => {
        if (listeners.delete(listener) && listeners.size === 0) {
          if (topic === 'events') {
            this.#eventsBefore = false
          }
          if (topic === 'logs') {
            this.#logsBefore = false
          }
          if (this.#authenticated) {
            this.#send(this.#nextId++, { case: 'unsubscribe', value: { topic } })
          }
        }
      },
    }
  }

  #wanted(): Topic[] {
    const topics: Topic[] = []
    if (this.#state.size > 0) {
      topics.push('state')
    }
    if (this.#leases.size > 0) {
      topics.push('leases')
    }
    if (this.#counters.size > 0) {
      topics.push('counters')
    }
    if (this.#events.size > 0) {
      topics.push('events')
    }
    if (this.#logs.size > 0) {
      topics.push('logs')
    }
    if (this.#traffic.size > 0) {
      topics.push('traffic')
    }
    return topics
  }

  #subscribe(topic: Topic): void {
    // Events carry no number to tell a repeat by, so a resumed subscription asks for no
    // backlog and says instead that some may have passed while the socket was away.
    const resumed = topic === 'events' && this.#eventsBefore
    const backlog = topic === 'events' && !resumed ? this.#backlog : 0
    this.#send(this.#nextId++, { case: 'subscribe', value: { topic, backlog } })
    if (topic === 'events') {
      this.#eventsBefore = true
      if (resumed) {
        this.#lost()
      }
    }
    if (topic === 'logs') {
      // The log is sent from the subscription on: what was written while the socket was away
      // was not, and whoever follows it is told so.
      if (this.#logsBefore) {
        this.#logsLost()
      }
      this.#logsBefore = true
    }
  }

  #send(id: number, body: NonNullable<MessageInitShape<typeof ClientMsgSchema>['body']>): void {
    this.#socket?.send(toBinary(ClientMsgSchema, create(ClientMsgSchema, { id, body })))
  }

  #set(connection: Connection): void {
    if (this.#connection !== connection) {
      this.#connection = connection
      deliver(this.#onConnection, connection)
    }
  }

  /** Make sure a socket is there or on its way. Without a token there is no session to open one for. */
  #open(): void {
    if (this.#socket !== null) {
      return
    }
    const token = this.#deps.store.get()
    if (token === null) {
      throw new RouterError(ErrorCode.UNAUTHENTICATED, 'not logged in')
    }
    // A call made while waiting to reconnect does not wait.
    this.#deps.timers.clear(this.#retry)
    this.#retry = undefined
    const socket = this.#deps.webSocket(this.#deps.url)
    socket.binaryType = 'arraybuffer'
    socket.onopen = () => {
      if (this.#socket === socket) {
        this.#authId = this.#nextId++
        this.#send(this.#authId, { case: 'auth', value: { token } })
      }
    }
    socket.onmessage = (event) => {
      if (this.#socket === socket) {
        this.#received(event.data)
      }
    }
    socket.onclose = (event) => {
      if (this.#socket === socket) {
        this.#closed(event.code)
      }
    }
    this.#socket = socket
    // An attempt into a dead network gets no answer of any kind; the operating system would
    // wait minutes. It is given as long as a probe is and then tried again.
    this.#opening = this.#deps.timers.set(() => {
      this.#opening = undefined
      this.#gone()
    }, this.#deps.probeTimeoutMs)
    if (this.#connection === 'idle') {
      this.#set('connecting')
    }
  }

  #received(data: unknown): void {
    const frame = bytes(data)
    let message: ServerMsg
    try {
      if (frame === null) {
        throw new TypeError('not a binary frame')
      }
      message = fromBinary(ServerMsgSchema, frame)
    } catch {
      // Whatever is at the far end is not speaking the envelope: start again.
      this.#gone()
      return
    }
    this.#dispatch(message)
    this.#watch()
  }

  #dispatch(message: ServerMsg): void {
    if (message.id === 0) {
      this.#pushed(message)
    } else if (message.id === this.#authId) {
      if (message.body.case === 'response') {
        this.#ready()
      }
    } else {
      const waiting = this.#waiting.get(message.id)
      if (waiting !== undefined) {
        this.#waiting.delete(message.id)
        this.#deps.timers.clear(waiting.deadline)
        if (message.body.case === 'response') {
          waiting.resolve(message.body.value)
        } else if (message.body.case === 'error') {
          const { code, message: text, retryAfterSecs } = message.body.value
          waiting.reject(new RouterError(code, text, { retryAfterSecs }))
        } else {
          waiting.reject(new RouterError(ErrorCode.INTERNAL, 'the router answered a request with something else'))
        }
      }
    }
  }

  /** `Auth` was acknowledged: subscribe what is wanted, then send what was held. */
  #ready(): void {
    this.#authenticated = true
    this.#attempt = 0
    this.#deps.timers.clear(this.#opening)
    this.#opening = undefined
    this.#set('open')
    for (const topic of this.#wanted()) {
      this.#subscribe(topic)
    }
    const held = this.#held
    this.#held = []
    for (const { id, ask } of held) {
      this.#send(id, { case: 'request', value: { body: ask } })
    }
  }

  #pushed(message: ServerMsg): void {
    const body = message.body
    if (body.case === 'telemetry') {
      const pushed = body.value.body
      if (pushed.case === 'state') {
        deliver(this.#state, pushed.value)
      } else if (pushed.case === 'leases') {
        deliver(this.#leases, pushed.value)
      } else if (pushed.case === 'counters') {
        deliver(this.#counters, pushed.value)
      } else if (pushed.case === 'traffic') {
        deliver(this.#traffic, pushed.value)
      }
    } else if (body.case === 'event') {
      deliver(
        [...this.#events].map((listener) => listener.onPush),
        body.value,
      )
    } else if (body.case === 'logs') {
      deliver(
        [...this.#logs].map((listener) => listener.onPush),
        body.value,
      )
    } else if (body.case === 'error' && body.value.code === ErrorCode.DATA_LOSS) {
      // The router says which topic's pushes it dropped; one that says nothing means events.
      if (body.value.topic === 'logs') {
        this.#logsLost()
      } else {
        this.#lost()
      }
    }
  }

  #logsLost(): void {
    deliver(
      [...this.#logs].flatMap((listener) => (listener.onLost === undefined ? [] : [() => listener.onLost?.()])),
      undefined,
    )
  }

  #lost(): void {
    deliver(
      [...this.#events].flatMap((listener) => (listener.onLost === undefined ? [] : [() => listener.onLost?.()])),
      undefined,
    )
  }

  /** The socket ended from the far side, or the network's. */
  #closed(code: number): void {
    if (code === CLOSE_UNAUTHENTICATED) {
      // The router no longer takes the token. Before it had accepted it on this socket, the
      // session had lapsed (or the router restarted); after, it was ended from elsewhere.
      this.#end(this.#leaving ? 'logout' : this.#authenticated ? 'revoked' : 'lapsed')
      return
    }
    // Anything else, 1013 (no place free) included, is a socket lost and a session kept.
    this.#gone()
  }

  /** The socket is lost. If anyone is listening it is made again, later each time it fails. */
  #gone(): void {
    this.#drop('the connection to the router was lost')
    if (this.#wanted().length === 0) {
      this.#set('idle')
      return
    }
    this.#set('reconnecting')
    const { timers } = this.#deps
    this.#retry = timers.set(() => {
      this.#retry = undefined
      try {
        this.#open()
      } catch {
        // The token went while the socket was away.
        this.#end('lapsed')
      }
    }, delayMs(this.#attempt, timers.random()))
    this.#attempt += 1
  }

  /**
   * A browser cannot see the router's pings, so a connection that died without a close (a
   * laptop that slept, a link that went) would sit open for ever. After a silence the router
   * is asked for its state, and if nothing at all comes back the socket is not believed.
   */
  #watch(): void {
    const { timers, probeAfterMs, probeTimeoutMs } = this.#deps
    timers.clear(this.#silence)
    timers.clear(this.#probe)
    this.#probe = undefined
    this.#silence = !this.#authenticated
      ? undefined
      : timers.set(() => {
          this.#silence = undefined
          this.request({ case: 'getState', value: {} }).catch(() => undefined)
          this.#probe = timers.set(() => {
            this.#probe = undefined
            this.#gone()
          }, probeTimeoutMs)
        }, probeAfterMs)
  }

  /** Stop every timer and start counting failures afresh. */
  #rest(): void {
    const { timers } = this.#deps
    timers.clear(this.#retry)
    this.#retry = undefined
    this.#attempt = 0
  }

  /** Let go of the socket; whatever was waiting on it is told the router is not there. */
  #drop(why: string): void {
    const socket = this.#socket
    this.#socket = null
    this.#authenticated = false
    this.#held = []
    this.#deps.timers.clear(this.#silence)
    this.#deps.timers.clear(this.#probe)
    this.#deps.timers.clear(this.#opening)
    this.#silence = undefined
    this.#probe = undefined
    this.#opening = undefined
    if (socket !== null) {
      socket.onopen = null
      socket.onmessage = null
      socket.onclose = null
      socket.onerror = null
      socket.close()
    }
    const waiting = [...this.#waiting.values()]
    this.#waiting.clear()
    for (const { reject, deadline } of waiting) {
      this.#deps.timers.clear(deadline)
      reject(new RouterError(ErrorCode.UNAVAILABLE, why))
    }
  }

  #forget(): void {
    this.#state.clear()
    this.#counters.clear()
    this.#traffic.clear()
    this.#events.clear()
    this.#eventsBefore = false
    this.#logs.clear()
    this.#logsBefore = false
  }

  /** The session is over: nothing is kept, nothing reconnects, and whoever listens is told why. */
  #end(reason: SessionEnd): void {
    this.#leaving = false
    this.#deps.store.clear()
    this.#forget()
    this.#drop('the session ended')
    this.#rest()
    this.#set('idle')
    deliver(this.#onSessionEnd, reason)
  }
}
