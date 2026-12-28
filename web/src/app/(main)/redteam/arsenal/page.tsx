"use client";

import * as React from "react";

import { SearchIcon, SwordsIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

interface ArsenalItem {
  name: string;
  category: string;
  description: string;
  skillId?: string;
  tags: string[];
}

const CATEGORIES = [
  "AD Attacks",
  "Web Exploitation",
  "Mobile Security",
  "Cloud & Infra",
  "C2 Operations",
  "Reverse Engineering",
  "Post-Exploitation",
  "Recon",
  "Code Audit",
  "Exploit Development",
  "Red Team Operations",
  "Stealth",
];

export default function ArsenalPage() {
  const [items, _setItems] = React.useState<ArsenalItem[]>([]);
  const [search, setSearch] = React.useState("");
  const [activeCategory, setActiveCategory] = React.useState<string | null>(null);

  React.useEffect(() => {
    // API endpoint not wired yet — items remain empty until backend is connected
  }, []);

  const filtered = items.filter(
    (i) =>
      (!activeCategory || i.category === activeCategory) &&
      (!search ||
        i.name.toLowerCase().includes(search.toLowerCase()) ||
        i.description.toLowerCase().includes(search.toLowerCase())),
  );

  return (
    <div className="flex flex-col gap-6 p-6">
      <div>
        <h1 className="font-bold text-2xl tracking-tight">{t("Arsenal Kit")}</h1>
        <p className="text-muted-foreground">
          {t("Complete offensive toolkit: skills, custom tools, attack chains, and playbooks")}
        </p>
      </div>

      <div className="flex gap-3">
        <div className="relative flex-1">
          <SearchIcon className="absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder={t("Search arsenal...")}
            className="pl-10"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <Badge
          variant={!activeCategory ? "default" : "outline"}
          className="cursor-pointer"
          onClick={() => setActiveCategory(null)}
        >
          {t("All")}
        </Badge>
        {CATEGORIES.map((cat) => (
          <Badge
            key={cat}
            variant={activeCategory === cat ? "default" : "outline"}
            className="cursor-pointer"
            onClick={() => setActiveCategory(activeCategory === cat ? null : cat)}
          >
            {cat}
          </Badge>
        ))}
      </div>

      {items.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12">
            <SwordsIcon className="mb-4 h-12 w-12 text-muted-foreground/50" />
            <h3 className="font-semibold text-lg">{t("Arsenal Kit")}</h3>
            <p className="mt-2 max-w-md text-center text-muted-foreground text-sm">
              {t(
                "29+ offensive skills, custom tools, C2 adapters, redirector configs, attack chain playbooks, and stealth/fingerprint control — all integrated into NeuroArtex.",
              )}
            </p>
            <div className="mt-4 flex flex-wrap justify-center gap-2">
              {CATEGORIES.map((c) => (
                <Badge key={c} variant="secondary">
                  {c}
                </Badge>
              ))}
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {filtered.map((item) => (
            <Card key={item.name} className="cursor-pointer transition-colors hover:bg-accent/50">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">{item.name}</CardTitle>
                <CardDescription>{item.category}</CardDescription>
              </CardHeader>
              <CardContent>
                <p className="text-muted-foreground text-xs">{item.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {item.tags.map((tag) => (
                    <Badge key={tag} variant="outline" className="text-xs">
                      {tag}
                    </Badge>
                  ))}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
