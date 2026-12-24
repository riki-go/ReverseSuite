"""M6.1 intra-procedural value-set tests."""
import unittest
from pathlib import Path

from reversesuite import callgraph, valueflow

FIXTURES = Path("fixtures/frozen")


class ValueflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (FIXTURES / "b.exe").read_bytes()
        cls.graph = callgraph.build(cls.data, use_valueflow=True)

    def test_global_to_function_pointer_chain(self):
        edge = next(e for e in self.graph.edges if e.site == 0x138B)
        self.assertEqual(edge.kind, callgraph.KIND_INDIRECT_RESOLVED)
        self.assertEqual(edge.callee, 0x1970)
        self.assertEqual(edge.via, 0x1378)

    def test_sites_resolved_by_valueflow(self):
        # 0x138b, and 0x16eb: `lea r8, [0x1650]; jmp 0x16dd; call r8`, whose target is
        # a function only the exception table names.
        self.assertEqual(self.graph.valueflow_resolved, 2)
        self.assertIn((0x16EB, 0x1650), [(e.site, e.callee) for e in self.graph.edges])
        resolved = [e for e in self.graph.edges if e.kind == callgraph.KIND_INDIRECT_RESOLVED]
        self.assertEqual(len(resolved), 18)

    def test_every_resolved_target_is_a_node(self):
        nodes = set(self.graph.nodes)
        for edge in self.graph.edges:
            if edge.kind == callgraph.KIND_INDIRECT_RESOLVED and edge.callee is not None:
                self.assertIn(edge.callee, nodes)

    def test_unresolved_calls_stay_counted(self):
        # M6.2 resolves two more sites through stack spills / IAT loads (17 -> 13 in total),
        # the remaining ones take pointers returned by other calls.
        self.assertEqual(self.graph.indirect_calls, 13)
        self.assertEqual(self.graph.interproc_resolved, 2)

    def test_direct_and_import_totals_unchanged(self):
        kinds = {}
        for edge in self.graph.edges:
            kinds[edge.kind] = kinds.get(edge.kind, 0) + 1
        self.assertEqual(kinds["direct"], 71)
        self.assertEqual(kinds["import"], 58)  # +2 resolved as import calls by M6.2
        self.assertEqual(kinds["tail"], 2)

    def test_deterministic(self):
        again = callgraph.build(self.data, use_valueflow=True)
        self.assertEqual(self.graph.as_dict(), again.as_dict())

    def test_image_view_maps_sections(self):
        view = valueflow.ImageView(self.data)
        self.assertIsNotNone(view.offset(0x1000))
        self.assertIsNone(view.offset(0x0))


if __name__ == "__main__":
    unittest.main()