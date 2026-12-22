package com.mapinboot.starter.autoconfigure;

import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

// SDK 분석 작업의 제한 시간 종료
final class MapInBootExecutor extends ThreadPoolExecutor {
    private static final Log log = LogFactory.getLog(MapInBootExecutor.class);
    private volatile Thread workerThread;

    MapInBootExecutor() {
        super(1, 1, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(), runnable -> {
            Thread thread = new Thread(runnable, "map-in-boot-runtime");
            thread.setDaemon(true);
            return thread;
        });
    }

    @Override
    protected void beforeExecute(Thread thread, Runnable task) {
        workerThread = thread;
        super.beforeExecute(thread, task);
    }

    // 진행 중 분석을 제한 시간만 기다린 뒤 인터럽트
    @Override
    public void shutdown() {
        super.shutdown();
        if (Thread.currentThread() == workerThread) {
            return;
        }
        try {
            if (!awaitTermination(1, TimeUnit.SECONDS)) {
                shutdownNow();
                if (!awaitTermination(1, TimeUnit.SECONDS)) {
                    log.warn("[Map in Boot] 분석 작업 종료 지연 | 영향: 작업이 종료되지 않을 수 있음"
                            + " | 조치: 종료 중인 분석 작업을 확인하세요.");
                }
            }
        } catch (InterruptedException exception) {
            shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
