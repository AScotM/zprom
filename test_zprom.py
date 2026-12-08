import json
import unittest
import main as z

class RegressionTests(unittest.TestCase):
    def test_window(self):
        stats = z.RollingStats()
        for i in range(300):
            stats.push(i)
        self.assertEqual(stats.count, 256)
        self.assertEqual(stats.minimum, 44)

    def test_default_freeze(self):
        self.assertTrue(z.build_parser().parse_args([]).anomaly_freeze_baseline)

    def test_cooldown_freeze(self):
        state = z.MonitorState(z.MonitorConfig(), z.SelfTestReader(1, 1))
        item = z.InterfaceState()
        item.metric_status['rx_bps'] = z.MetricStatus(severity='critical')
        state.maybe_update_baseline(item, z.InterfaceRates(elapsed=1), [])
        self.assertEqual(item.baseline.rx_bps.count, 0)

    def test_zero_baseline(self):
        engine = z.AnomalyEngine(z.ThresholdPolicy())
        status, event = engine.analyze_metric('eth0', 1, 1, 'rx_bps', 10000, z.BaselineSnapshot(10,0,0,0,0))
        self.assertIsNone(status.ratio)
        self.assertEqual(status.severity, 'critical')
        json.dumps(z.asdict(event), allow_nan=False)

    def test_collection(self):
        state = z.MonitorState(z.MonitorConfig(selftest_mode=True), z.SelfTestReader(2, 1))
        self.assertFalse(state.ready())
        state.update()
        self.assertTrue(state.ready())
        self.assertEqual(state.interfaces['sim1'].health.status, 'unknown')
        self.assertNotIn('zprom_rx_bytes_per_second{', z.PrometheusRenderer.render(state))
        state.update()
        self.assertIn('zprom_rx_bytes_per_second{', z.PrometheusRenderer.render(state))
        self.assertEqual(state.interfaces['sim1'].counter_resets, 0)
        json.dumps(state.snapshot(), allow_nan=False)

if __name__ == '__main__':
    unittest.main()
