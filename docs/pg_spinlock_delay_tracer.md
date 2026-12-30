[← Back to README](https://github.com/jnidzwetzki/pg-lock-tracer#readme)

# pg_spinlock_delay_tracer

`pg_spinlock_delay_tracer` allows tracing spinlock delays in a PostgreSQL process. Spin locks are used in PostgreSQL to protect short critical sections in the code. If another process already holds a spinlock, the requesting process will repeatedly check (i.e., "spin") until the lock becomes available. If the lock is held for a longer period, PostgreSQL performs a ["spin delay"](https://github.com/postgres/postgres/blob/0c8e082fba8d36434552d3d7800abda54acafd57/src/backend/storage/lmgr/s_lock.c#L106) and yields the CPU for a short time to avoid busy-waiting. Such delays are reported via the `pg_spinlock_delay_tracer`. For each delay, it prints the content of the `SpinDelayStatus` structure, which contains information about the number of spins, delays, and the current delay time. Additionally, the function name and source code location where the spin delay occurred are reported.

## Usage Examples
```shell
# Trace the spinlock delays of the given PostgreSQL binary
pg_spinlock_delay_tracer -x /usr/lib/postgresql/17/bin/postgres

# Trace the spinlock delays of the PID 1234
pg_spinlock_delay_tracer -p 1234 -x /usr/lib/postgresql/17/bin/postgres

# Download the debug symbols (only for Debian's own packages, see Debuginfod in the README)
sudo pg_spinlock_delay_tracer -x /usr/lib/postgresql/17/bin/postgres --debuginfod-urls https://debuginfod.debian.net
```

## Example Output
To reproduce a spinlock delay, follow these steps to simulate a delay at the WAL insert position. First, start two different sessions connected to the same database. Then, create two tables:

```sql
CREATE TABLE mydata1 (id INT);
CREATE TABLE mydata2 (id INT);
```

Next, open a debugger and set a breakpoint in the function `ReserveXLogInsertLocation` after the spin lock `SpinLockAcquire(&Insert->insertpos_lck);` is acquired. Afterward, start the `pg_spinlock_delay_tracer` and perform two inserts in the two different sessions:

```sql
# Session 1
INSERT INTO mydata1 VALUES(1);
# Session 2
INSERT INTO mydata2 VALUES(2);
```

Note: Two different tables are used to prevent both sessions from trying to lock the same buffer and waiting for each other on a different lock.

The debugger should stop in the first session at the breakpoint. Furthermore, the pg_spinlock_delay_tracer should report spinlock delays in the second session, as the first session holds the spinlock for a longer period.

```text
pg_spinlock_delay_tracer -x /usr/lib/postgresql/17/bin/postgres
[...]
13180680737869452 [Pid 1864403] SpinDelay spins=996 delays=939 cur_delay=566086 at ReserveXLogInsertLocation, xlog.c:1132
13180680737874986 [Pid 1864403] SpinDelay spins=997 delays=939 cur_delay=566086 at ReserveXLogInsertLocation, xlog.c:1132
13180680737880522 [Pid 1864403] SpinDelay spins=998 delays=939 cur_delay=566086 at ReserveXLogInsertLocation, xlog.c:1132
13180680737886009 [Pid 1864403] SpinDelay spins=999 delays=939 cur_delay=566086 at ReserveXLogInsertLocation, xlog.c:1132
13180681304189362 [Pid 1864403] SpinDelay spins=0 delays=940 cur_delay=661655 at ReserveXLogInsertLocation, xlog.c:1132
13180681304227806 [Pid 1864403] SpinDelay spins=1 delays=940 cur_delay=661655 at ReserveXLogInsertLocation, xlog.c:1132
13180681304241759 [Pid 1864403] SpinDelay spins=2 delays=940 cur_delay=661655 at ReserveXLogInsertLocation, xlog.c:1132
13180681304255150 [Pid 1864403] SpinDelay spins=3 delays=940 cur_delay=661655 at ReserveXLogInsertLocation, xlog.c:1132
[...]
```
