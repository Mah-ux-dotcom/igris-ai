'use client';

import { Beaker } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
  DropdownMenuLabel,
  DropdownMenuSeparator,
} from '@/components/ui/dropdown-menu';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { demoScenarios, DemoScenario } from '@/lib/demo-scenarios';

interface DemoScenarioButtonProps {
  scanType: 'email' | 'text' | 'link' | 'audio' | 'file';
  onLoad: (scenario: DemoScenario) => void;
}

export function DemoScenarioButton({ scanType, onLoad }: DemoScenarioButtonProps) {
  const scenarios = demoScenarios.filter((s) => s.scanType === scanType);

  if (scenarios.length === 0) return null;

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" size="sm" className="gap-2">
          <Beaker className="h-4 w-4" />
          Demo Scenarios
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64">
        <DropdownMenuLabel className="flex items-center justify-between">
          Synthetic Demo Data
          <Badge variant="secondary" className="text-[9px]">DEMO</Badge>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        {scenarios.map((s) => (
          <DropdownMenuItem
            key={s.id}
            onClick={() => onLoad(s)}
            className="flex flex-col items-start gap-1 py-2"
          >
            <span className="text-sm font-medium">{s.name}</span>
            <span className="text-xs text-muted-foreground">{s.description}</span>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
