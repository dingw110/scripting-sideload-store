// 安装 / 续期任务协同控制器：
// - 支持跨阶段「暂停 / 继续」（DownloadManager 原生挂起恢复、签名/打包循环挂起、AFC 传输重传恢复）
// - 支持全链路「立即取消」（AbortSignal 中断网络请求、DownloadManager 取消清理、AFC FileTask.cancel() 中断上传）

export class TaskCancelledError extends Error {
  readonly isTaskCancelled = true;

  constructor(message = "已取消") {
    super(message);
    this.name = "TaskCancelledError";
  }
}

export function isTaskCancelledError(err: unknown): boolean {
  if (!err) return false;
  if (err instanceof TaskCancelledError) return true;
  if (typeof err === "object" && (err as { isTaskCancelled?: boolean }).isTaskCancelled === true) {
    return true;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return msg === "已取消" || msg.includes("TaskCancelledError");
}

export interface TaskPauseHooks {
  onPause?: () => Promise<void> | void;
  onResume?: () => Promise<void> | void;
}

export interface TaskControlSnapshot {
  paused: boolean;
  cancelled: boolean;
  canPause: boolean;
}

export interface TaskAbortSignal {
  readonly aborted: boolean;
  addEventListener(type: "abort", listener: () => void, options?: { once?: boolean }): void;
  removeEventListener(type: "abort", listener: () => void): void;
}

export class TaskController {
  private _paused = false;
  private _cancelled = false;
  private _canPause = true;
  private readonly _abortListeners = new Set<() => void>();
  private readonly _signal: TaskAbortSignal;
  private _pauseWaiters: Array<{
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];
  private _pauseHooks: TaskPauseHooks | null = null;
  private readonly _cancelCleanups = new Set<() => Promise<void> | void>();
  private readonly _listeners = new Set<(snap: TaskControlSnapshot) => void>();

  constructor() {
    const self = this;
    this._signal = {
      get aborted(): boolean {
        return self._cancelled;
      },
      addEventListener(_type: "abort", listener: () => void) {
        if (self._cancelled) {
          listener();
          return;
        }
        self._abortListeners.add(listener);
      },
      removeEventListener(_type: "abort", listener: () => void) {
        self._abortListeners.delete(listener);
      },
    };
  }

  get paused(): boolean {
    return this._paused;
  }

  get cancelled(): boolean {
    return this._cancelled;
  }

  get canPause(): boolean {
    return this._canPause;
  }

  get signal(): TaskAbortSignal {
    return this._signal;
  }

  snapshot(): TaskControlSnapshot {
    return {
      paused: this._paused,
      cancelled: this._cancelled,
      canPause: this._canPause,
    };
  }

  subscribe(listener: (snap: TaskControlSnapshot) => void): () => void {
    this._listeners.add(listener);
    return () => {
      this._listeners.delete(listener);
    };
  }

  private emit(): void {
    const snap = this.snapshot();
    for (const fn of Array.from(this._listeners)) {
      try {
        fn(snap);
      } catch {
        // ignore listener errors
      }
    }
  }

  setCanPause(allow: boolean): void {
    if (this._canPause === allow) return;
    this._canPause = allow;
    this.emit();
  }

  /**
   * 绑定当前活跃底层传输的暂停/恢复钩子（例如 DownloadManager.Task.suspend / resume），返回解绑函数。
   */
  setPauseHooks(hooks: TaskPauseHooks | null): () => void {
    this._pauseHooks = hooks;
    if (hooks && this._paused && !this._cancelled) {
      void Promise.resolve(hooks.onPause?.()).catch(() => undefined);
    }
    return () => {
      if (this._pauseHooks === hooks) {
        this._pauseHooks = null;
      }
    };
  }

  /**
   * 注册取消时的即时清理回调（如取消 DownloadTask 或 AFC FileTask），返回解绑函数。
   */
  addCancelCleanup(fn: () => Promise<void> | void): () => void {
    if (this._cancelled) {
      void Promise.resolve(fn()).catch(() => undefined);
      return () => undefined;
    }
    this._cancelCleanups.add(fn);
    return () => {
      this._cancelCleanups.delete(fn);
    };
  }

  async pause(): Promise<void> {
    if (this._cancelled || this._paused || !this._canPause) return;
    this._paused = true;
    this.emit();
    try {
      await this._pauseHooks?.onPause?.();
    } catch {
      // ignore底层挂起瞬态错误
    }
  }

  async resume(): Promise<void> {
    if (this._cancelled || !this._paused) return;
    this._paused = false;
    this.emit();
    try {
      await this._pauseHooks?.onResume?.();
    } catch {
      // ignore
    }
    const waiters = this._pauseWaiters.splice(0);
    for (const w of waiters) {
      w.resolve();
    }
  }

  async togglePause(): Promise<boolean> {
    if (this._paused) {
      await this.resume();
      return false;
    }
    await this.pause();
    return this._paused;
  }

  async cancel(): Promise<void> {
    if (this._cancelled) return;
    this._cancelled = true;
    this._paused = false;
    this.emit();

    const abortFns = Array.from(this._abortListeners);
    this._abortListeners.clear();
    for (const fn of abortFns) {
      try {
        fn();
      } catch {
        // ignore
      }
    }

    const waiters = this._pauseWaiters.splice(0);
    const err = new TaskCancelledError();
    for (const w of waiters) {
      w.reject(err);
    }

    const cleanups = Array.from(this._cancelCleanups);
    this._cancelCleanups.clear();
    await Promise.allSettled(cleanups.map((fn) => Promise.resolve(fn())));
  }

  throwIfCancelled(): void {
    if (this._cancelled) {
      throw new TaskCancelledError();
    }
  }

  async waitIfPaused(): Promise<void> {
    this.throwIfCancelled();
    while (this._paused && !this._cancelled) {
      await new Promise<void>((resolve, reject) => {
        this._pauseWaiters.push({ resolve, reject });
      });
    }
    this.throwIfCancelled();
  }

  /**
   * 阶段检查点：
   * - 若已取消，立即抛出 `TaskCancelledError`
   * - 若已暂停，挂起等待直至用户点击「继续」或「取消」
   * - 若 `yieldLoop === true`，主动让出一帧事件循环以便 UI 刷新与响应按钮点击
   */
  async checkpoint(yieldLoop = false): Promise<void> {
    this.throwIfCancelled();
    if (this._paused) {
      await this.waitIfPaused();
    }
    if (yieldLoop) {
      await new Promise<void>((r) => setTimeout(r, 0));
      this.throwIfCancelled();
      if (this._paused) {
        await this.waitIfPaused();
      }
    }
  }
}
